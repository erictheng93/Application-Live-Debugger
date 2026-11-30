use super::*;
use aya::{
    Ebpf,
    maps::{Array, MapData, Queue, RingBuf},
    programs::{KProbe, RawTracePoint, UProbe},
};
use std::{
    fs::File,
    mem::{MaybeUninit, size_of},
    num::NonZeroU32,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

fn monotonic() -> Result<u64, &'static str> {
    let mut t = MaybeUninit::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, t.as_mut_ptr()) } != 0 {
        return Err("clock_failed");
    }
    let t = unsafe { t.assume_init() };
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

// Aya's classic KProbe attach selects CPU 0. Use the same Linux kprobe PMU on
// every possible CPU so a credential change cannot bypass revocation by migration.
fn watch_credentials(program: BorrowedFd<'_>) -> Result<Vec<OwnedFd>, &'static str> {
    use aya_obj::generated::{
        PERF_EVENT_IOC_ENABLE, PERF_EVENT_IOC_SET_BPF, PERF_FLAG_FD_CLOEXEC, perf_event_attr,
    };
    let cpus = aya::util::online_cpus().map_err(|_| "cpu_topology_unavailable")?;
    let possible = aya::util::nr_cpus()
        .map_err(|_| "cpu_topology_unavailable")?
        .get() as usize;
    if cpus.len() != possible || cpus.len() > 1024 {
        return Err("unsupported_cpu_topology");
    }
    let mut attr: perf_event_attr = unsafe { std::mem::zeroed() };
    attr.type_ = std::fs::read_to_string("/sys/bus/event_source/devices/kprobe/type")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .ok_or("credential_guard_unavailable")?;
    attr.size = size_of::<perf_event_attr>() as u32;
    attr.set_disabled(1);
    attr.__bindgen_anon_3.config1 = c"commit_creds".as_ptr() as u64;
    let mut hooks = Vec::with_capacity(cpus.len());
    for cpu in cpus {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr,
                -1i64,
                i64::from(cpu),
                -1i64,
                u64::from(PERF_FLAG_FD_CLOEXEC),
            )
        };
        if fd < 0 {
            return Err("attach_credential_guard_failed");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        if unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                PERF_EVENT_IOC_SET_BPF as _,
                program.as_raw_fd(),
            )
        } != 0
            || unsafe { libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_ENABLE as _, 0) } != 0
        {
            return Err("attach_credential_guard_failed");
        }
        hooks.push(fd);
    }
    Ok(hooks)
}

pub struct Session {
    bpf: Ebpf,
    stopped: bool,
    credential_hooks: Vec<OwnedFd>,
    ring: RingBuf<MapData>,
    counts: Array<MapData, u64>,
    revoked: Array<MapData, u64>,
    plan: WirePlan,
}

impl Session {
    /// The caller supplies a deployment-trusted precompiled object and a pinned executable.
    /// Recheck the registered PID, executable, policy and process incarnation in is_current.
    pub fn attach(
        object: &[u8],
        executable: &File,
        plan: Plan,
        is_current: impl FnOnce() -> bool,
    ) -> Result<Self, &'static str> {
        crate::verify_kernel()?;
        let mut wire = plan.wire(monotonic()?)?;
        let pid = NonZeroU32::new(plan.pid).ok_or("invalid_plan")?;
        let mut bpf = Ebpf::load(object).map_err(|_| "load_object_failed")?;
        let mut plans = Array::try_from(bpf.take_map("PLAN").ok_or("invalid_object")?)
            .map_err(|_| "invalid_object")?;
        plans.set(0, &wire, 0).map_err(|_| "map_failed")?;
        let mut tickets: Queue<_, u32> =
            Queue::try_from(bpf.take_map("TICKETS").ok_or("invalid_object")?)
                .map_err(|_| "invalid_object")?;
        for ticket in 0..u32::from(plan.max_events) {
            tickets.push(&ticket, 0).map_err(|_| "map_failed")?;
        }
        let trace: &mut RawTracePoint = bpf
            .program_mut("revoke_exec")
            .ok_or("invalid_object")?
            .try_into()
            .map_err(|_| "invalid_object")?;
        trace.load().map_err(|_| "load_exec_guard_failed")?;
        trace
            .attach("sched_process_exec")
            .map_err(|_| "attach_exec_guard_failed")?;
        let creds: &mut KProbe = bpf
            .program_mut("revoke_creds")
            .ok_or("invalid_object")?
            .try_into()
            .map_err(|_| "invalid_object")?;
        creds.load().map_err(|_| "load_credential_guard_failed")?;
        let credential_hooks = watch_credentials(
            creds
                .fd()
                .map_err(|_| "load_credential_guard_failed")?
                .as_fd(),
        )?;
        let target = format!("/proc/self/fd/{}", executable.as_raw_fd());
        let programs: &[&str] = if plan.mode == Mode::Return {
            &["observe_return", "observe"]
        } else {
            &["observe"]
        };
        for name in programs {
            let program: &mut UProbe = bpf
                .program_mut(name)
                .ok_or("invalid_object")?
                .try_into()
                .map_err(|_| "invalid_object")?;
            program.load().map_err(|_| "load_uprobe_failed")?;
            program
                .attach(
                    [plan.file_offset],
                    &target,
                    aya::programs::uprobe::UProbeScope::OneProcess(pid),
                )
                .map_err(|_| "attach_uprobe_failed")?;
        }
        let ring = RingBuf::try_from(bpf.take_map("EVENTS").ok_or("invalid_object")?)
            .map_err(|_| "invalid_object")?;
        let counts = Array::try_from(bpf.take_map("COUNTS").ok_or("invalid_object")?)
            .map_err(|_| "invalid_object")?;
        let revoked = Array::try_from(bpf.take_map("REVOKED").ok_or("invalid_object")?)
            .map_err(|_| "invalid_object")?;
        if !is_current() || revoked.get(&0, 0).map_err(|_| "map_failed")? != 0 {
            return Err("target_changed");
        }
        wire = plan.wire(monotonic()?)?;
        plans.set(0, &wire, 0).map_err(|_| "map_failed")?;
        let mut enabled: Array<_, u64> =
            Array::try_from(bpf.map_mut("ENABLED").ok_or("invalid_object")?)
                .map_err(|_| "invalid_object")?;
        enabled.set(0, &1, 0).map_err(|_| "map_failed")?;
        Ok(Self {
            bpf,
            stopped: false,
            credential_hooks,
            ring,
            counts,
            revoked,
            plan: wire,
        })
    }

    pub fn ring_fd(&self) -> BorrowedFd<'_> {
        self.ring.as_fd()
    }

    pub fn revoked(&self) -> Result<bool, &'static str> {
        Ok(self.revoked.get(&0, 0).map_err(|_| "map_failed")? != 0)
    }

    #[allow(clippy::should_implement_trait)] // The borrowed ring advances on each call and may become ready later.
    pub fn next(&mut self) -> Result<Option<RawEvent>, &'static str> {
        let Some(item) = self.ring.next() else {
            return Ok(None);
        };
        if item.len() != size_of::<RawEvent>() {
            return Err("invalid_event");
        }
        let event = unsafe { item.as_ptr().cast::<RawEvent>().read_unaligned() };
        if !event.valid(&self.plan) {
            return Err("invalid_event");
        }
        Ok(Some(event))
    }

    pub fn counts(&self) -> Result<(u64, u64), &'static str> {
        let attempts = self.counts.get(&0, 0).map_err(|_| "map_failed")?;
        let dropped = self.counts.get(&1, 0).map_err(|_| "map_failed")?;
        Ok((attempts.min(u64::from(self.plan.max_events)), dropped))
    }

    pub fn detach(mut self) -> Result<(), &'static str> {
        self.stop()
    }

    pub fn stop(&mut self) -> Result<(), &'static str> {
        if self.stopped {
            return Ok(());
        }
        self.disable()?;
        for name in ["observe", "observe_return", "revoke_creds", "revoke_exec"] {
            if name == "observe_return" && self.plan.mode != RETURN {
                continue;
            }
            match self.bpf.program_mut(name).ok_or("invalid_object")? {
                aya::programs::Program::UProbe(program) => program.unload(),
                aya::programs::Program::KProbe(program) => {
                    self.credential_hooks.clear();
                    program.unload()
                }
                aya::programs::Program::RawTracePoint(program) => program.unload(),
                _ => return Err("invalid_object"),
            }
            .map_err(|_| "detach_failed")?;
        }
        self.stopped = true;
        Ok(())
    }

    fn disable(&mut self) -> Result<(), &'static str> {
        let mut enabled: Array<_, u64> =
            Array::try_from(self.bpf.map_mut("ENABLED").ok_or("invalid_object")?)
                .map_err(|_| "invalid_object")?;
        enabled.set(0, &0, 0).map_err(|_| "map_failed")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}
