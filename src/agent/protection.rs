//! Operator stop switch and sustained target CPU limit.
use super::Result;
use std::{
    fs,
    io::ErrorKind,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_millis(250);

pub(super) fn admission(dir: &Path, tripped: &AtomicBool) -> Result<()> {
    match fs::symlink_metadata(dir.join("capture.disabled")) {
        Ok(_) => return Err("emergency_disabled"),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err("protection_unavailable"),
    }
    if tripped.load(Ordering::Acquire) {
        return Err("performance_limit");
    }
    Ok(())
}

pub(super) struct Monitor {
    clock: libc::clockid_t,
    cpu: Duration,
    time: Instant,
    consecutive: u8,
}

fn cpu_time(clock: libc::clockid_t) -> Result<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable until the call returns.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return Err("protection_unavailable");
    }
    Ok(Duration::new(
        ts.tv_sec.try_into().map_err(|_| "protection_unavailable")?,
        ts.tv_nsec
            .try_into()
            .map_err(|_| "protection_unavailable")?,
    ))
}

impl Monitor {
    pub(super) fn new(pid: u32) -> Result<Self> {
        let pid = i32::try_from(pid).map_err(|_| "invalid_pid")?;
        let mut clock = 0;
        // SAFETY: clock points to writable storage and pid is an approved Linux PID.
        if unsafe { libc::clock_getcpuclockid(pid, &mut clock) } != 0 {
            return Err("protection_unavailable");
        }
        Ok(Self {
            clock,
            cpu: cpu_time(clock)?,
            time: Instant::now(),
            consecutive: 0,
        })
    }

    pub(super) fn check(&mut self, dir: &Path, limit: u16, tripped: &AtomicBool) -> Result<()> {
        let now = Instant::now();
        let wall = now.duration_since(self.time);
        if wall < WINDOW {
            return Ok(());
        }
        admission(dir, tripped)?;
        let cpu = cpu_time(self.clock)?;
        let delta = cpu.checked_sub(self.cpu).ok_or("protection_unavailable")?;
        self.consecutive = if delta.as_nanos() * 100 > wall.as_nanos() * u128::from(limit) {
            self.consecutive + 1
        } else {
            0
        };
        self.time = now;
        self.cpu = cpu;
        if self.consecutive >= 2 {
            tripped.store(true, Ordering::Release);
            return Err("performance_limit");
        }
        Ok(())
    }
}
