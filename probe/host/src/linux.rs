use super::*;
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, MapData, Queue, RingBuf},
    programs::{KProbe, RawTracePoint, UProbe},
};
use std::{
    fs::File,
    mem::{MaybeUninit, size_of},
    num::NonZeroU32,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
};

fn monotonic() -> Result<u64, &'static str> {
    let mut t = MaybeUninit::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, t.as_mut_ptr()) } != 0 {
        return Err("clock_failed");
    }
    let t = unsafe { t.assume_init() };
    Ok(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}

pub struct Session {
    bpf: Ebpf,
    stopped: bool,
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
        plan: Plan<'_>,
        is_current: impl FnOnce() -> bool,
    ) -> Result<Self, &'static str> {
        let task = crate::kernel::task_layout()?;
        let mut wire = plan.wire(monotonic()?, task)?;
        let pid = NonZeroU32::new(plan.pid).ok_or("invalid_plan")?;
        let mut loader = EbpfLoader::new();
        if plan.mode == Mode::BuiltinScalar {
            // A full 100-event budget occupies 29,600 bytes with ring record headers.
            loader.map_max_entries("EVENTS", 32 * 1024);
        }
        let mut bpf = loader.load(object).map_err(|_| "load_object_failed")?;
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
        // One kprobe perf event (pid -1, CPU 0) suffices: the kprobe is registered
        // globally and kprobe_perf_func runs the attached program on every CPU
        // before it consults the per-CPU perf event list (v6.6 trace_kprobe.c).
        creds
            .attach("commit_creds", 0)
            .map_err(|_| "attach_credential_guard_failed")?;
        let target = format!("/proc/self/fd/{}", executable.as_raw_fd());
        let programs: &[&str] = if plan.mode == Mode::Return {
            &["observe_exit", "observe"]
        } else {
            &["observe"]
        };
        for name in programs {
            let program: &mut UProbe = bpf
                .program_mut(name)
                .ok_or("invalid_object")?
                .try_into()
                .map_err(|_| "invalid_object")?;
            if !matches!(program.kind(), aya::programs::ProbeKind::Entry) {
                return Err("invalid_object");
            }
            let offsets = if *name == "observe_exit" {
                plan.return_offsets
            } else {
                std::slice::from_ref(&plan.file_offset)
            };
            program.load().map_err(|_| "load_uprobe_failed")?;
            program
                .attach(
                    offsets.iter().copied(),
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
        wire = plan.wire(monotonic()?, task)?;
        plans.set(0, &wire, 0).map_err(|_| "map_failed")?;
        let mut enabled: Array<_, u64> =
            Array::try_from(bpf.map_mut("ENABLED").ok_or("invalid_object")?)
                .map_err(|_| "invalid_object")?;
        enabled.set(0, &1, 0).map_err(|_| "map_failed")?;
        Ok(Self {
            bpf,
            stopped: false,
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

    pub fn condition_unmatched(&self) -> Result<u64, &'static str> {
        self.counts.get(&2, 0).map_err(|_| "map_failed")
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
        for name in ["observe", "observe_exit", "revoke_creds", "revoke_exec"] {
            if name == "observe_exit" && self.plan.mode != RETURN {
                continue;
            }
            match self.bpf.program_mut(name).ok_or("invalid_object")? {
                aya::programs::Program::UProbe(program) => program.unload(),
                aya::programs::Program::KProbe(program) => program.unload(),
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
