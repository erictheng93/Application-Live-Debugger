//! A separate process releases kernel-owned resources by killing a stalled agent.
use super::Result;
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const CONFIRM: u8 = 2;
const STALL: Duration = Duration::from_secs(3);
const HEARTBEAT: Duration = Duration::from_millis(250);

/// Time while the observer itself was not scheduled is not evidence against its peer.
pub(super) struct Observation {
    since: Instant,
    last_check: Instant,
    max_gap: Duration,
}

impl Observation {
    pub(super) fn new(interval: Duration) -> Self {
        let now = Instant::now();
        Self {
            since: now,
            last_check: now,
            max_gap: interval * 2,
        }
    }

    pub(super) fn tick(&mut self, now: Instant) {
        if now.duration_since(self.last_check) > self.max_gap {
            self.since = now;
        }
        self.last_check = now;
    }

    pub(super) fn stalled(&self, last_progress: Instant) -> bool {
        self.last_check
            .saturating_duration_since(last_progress.max(self.since))
            >= STALL
    }
}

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
    let mut requests = sender
        .try_clone()
        .and_then(tokio::net::UnixStream::from_std)
        .map_err(|_| "watchdog_unavailable")?;
    tokio::spawn(async move {
        loop {
            if heartbeat(&mut requests, &mut sender, tokio::time::sleep(HEARTBEAT))
                .await
                .is_err()
                || child.try_wait().ok() != Some(None)
            {
                eprintln!("agent_failed: watchdog lost");
                std::process::abort();
            }
        }
    });
    Ok(())
}

// The I/O path runs on the same runtime as the agent. A delayed timer can
// still answer a confirmation, while a stopped or wedged runtime cannot.
async fn heartbeat(
    requests: &mut tokio::net::UnixStream,
    sender: &mut UnixStream,
    timer: impl Future<Output = ()>,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut byte = [0];
    tokio::select! {
        _ = timer => {}
        received = requests.read_exact(&mut byte) => {
            received?;
            if byte != [CONFIRM] {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
    }
    sender.write_all(&[1])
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
    let channel = UnixStream::from(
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
    let Some(reason) = wait_for_stall(channel)? else {
        return Ok(());
    };
    // A broken monitor channel must also fail closed if the parent is stuck.
    // pidfd remains bound to the original task through PID reuse.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            parent_fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } != 0
    {
        return Err("watchdog_signal_failed");
    }
    eprintln!("agent_failed: {reason}");
    Ok(())
}

fn wait_for_stall(mut channel: UnixStream) -> Result<Option<&'static str>> {
    let interval = HEARTBEAT * 2;
    channel
        .set_read_timeout(Some(interval))
        .and_then(|()| channel.set_write_timeout(Some(interval)))
        .map_err(|_| "watchdog_unavailable")?;
    channel
        .write_all(&[1])
        .map_err(|_| "watchdog_unavailable")?;
    let mut observation = Observation::new(interval);
    let mut last_heartbeat = Instant::now();
    let mut confirming = false;
    loop {
        let mut buffer = [0; 64];
        let read = channel.read(&mut buffer);
        let now = Instant::now();
        observation.tick(now);
        let reason = match read {
            Ok(0) => return Ok(None),
            Ok(_) => {
                last_heartbeat = now;
                confirming = false;
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if !observation.stalled(last_heartbeat) {
                    continue;
                }
                if !confirming {
                    // Send one challenge for this uninterrupted stall window.
                    // Wait one more read interval for a pulse driven by socket readiness.
                    if channel.write_all(&[CONFIRM]).is_ok() {
                        confirming = true;
                        continue;
                    }
                    "watchdog killed agent after heartbeat channel failure"
                } else {
                    "watchdog killed a stalled agent after unanswered confirmation"
                }
            }
            Err(_) => "watchdog killed agent after heartbeat channel failure",
        };
        return Ok(Some(reason));
    }
}
use std::os::fd::AsFd;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responsive_runtime_answers_confirmation_without_a_timer_tick() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let (mut agent, observer) = UnixStream::pair().unwrap();
        agent.set_nonblocking(true).unwrap();
        runtime.block_on(async {
            use tokio::io::AsyncReadExt;
            let mut requests =
                tokio::net::UnixStream::from_std(agent.try_clone().unwrap()).unwrap();
            let monitor = std::thread::spawn(move || wait_for_stall(observer).unwrap());
            let mut ready = [0];
            requests.read_exact(&mut ready).await.unwrap();
            assert_eq!(ready, [1]);
            // No periodic pulse. Let the real monitor time out and challenge this runtime.
            heartbeat(&mut requests, &mut agent, std::future::pending())
                .await
                .unwrap();
            drop(requests);
            drop(agent);
            assert_eq!(monitor.join().unwrap(), None);
        });
    }

    #[test]
    fn suspended_observer_requires_a_fresh_stall_window() {
        let interval = Duration::from_millis(500);
        let mut observation = Observation::new(interval);
        let last_heartbeat = observation.last_check;
        for i in 1..6 {
            observation.tick(last_heartbeat + interval * i);
            assert!(!observation.stalled(last_heartbeat));
        }
        let resumed = last_heartbeat + Duration::from_secs(8);
        observation.tick(resumed);
        assert!(!observation.stalled(last_heartbeat));
        for i in 1..=6 {
            observation.tick(resumed + interval * i);
            assert_eq!(observation.stalled(last_heartbeat), i == 6);
        }
        assert!(!observation.stalled(resumed + interval * 5));
    }
}
