#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use ald_probe_wire::*;
use aya_ebpf::{
    bindings::pt_regs,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_prandom_u32, bpf_ktime_get_ns,
        bpf_probe_read_kernel, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{kprobe, map, raw_tracepoint, uprobe, uretprobe},
    maps::{Array, HashMap, Queue, RingBuf},
    programs::{ProbeContext, RawTracePointContext, RetProbeContext},
};
use core::{
    intrinsics::{AtomicOrdering, atomic_xadd},
    panic::PanicInfo,
};

// All maps are private to one load, attachment and session.
#[map]
static PLAN: Array<WirePlan> = Array::with_max_entries(1, 0);
#[map]
static ENABLED: Array<u64> = Array::with_max_entries(1, 0);
#[map]
static REVOKED: Array<u64> = Array::with_max_entries(1, 0);
#[map]
static TICKETS: Queue<u32> = Queue::with_max_entries(100, 0);
#[map]
static COUNTS: Array<u64> = Array::with_max_entries(2, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(16_384, 0);
#[map]
static CALLS: HashMap<u64, [u64; 2]> = HashMap::with_max_entries(128, 0);

#[raw_tracepoint]
pub fn revoke_exec(_: RawTracePointContext) -> u32 {
    revoke_current()
}

#[kprobe]
pub fn revoke_creds(_: ProbeContext) -> u32 {
    revoke_current()
}

#[inline(always)]
fn revoke_current() -> u32 {
    if let Some(plan) = PLAN.get(0)
        && plan.pid != 0
        && plan.pid == (bpf_get_current_pid_tgid() >> 32) as u32
    {
        let _ = REVOKED.set(0, &1, 0);
    }
    0
}

#[inline(always)]
fn allowed(plan: &WirePlan, now: u64, thread: u64) -> bool {
    plan.valid()
        && plan.pid == (thread >> 32) as u32
        && plan.uid == bpf_get_current_uid_gid() as u32
        && now >= plan.started_ns
        && now < plan.deadline_ns
        && ENABLED.get(0) == Some(&1)
        && REVOKED.get(0) == Some(&0)
}

#[inline(always)]
fn sampled(plan: &WirePlan) -> bool {
    plan.sample_percent == 100
        || unsafe { bpf_get_prandom_u32() } % 100 < u32::from(plan.sample_percent)
}

#[inline(always)]
fn register(regs: *const pt_regs, number: u8) -> Option<u64> {
    // The verifier prohibits dereferencing a context register after pointer arithmetic.
    // Read only the selected eight-byte slot with the typed kernel helper.
    let regs = unsafe { &*regs };
    let slot = match number {
        0 => &regs.rax,
        1 => &regs.rdx,
        2 => &regs.rcx,
        3 => &regs.rbx,
        4 => &regs.rsi,
        5 => &regs.rdi,
        6 => &regs.rbp,
        7 => &regs.rsp,
        8 => &regs.r8,
        9 => &regs.r9,
        10 => &regs.r10,
        11 => &regs.r11,
        12 => &regs.r12,
        13 => &regs.r13,
        14 => &regs.r14,
        15 => &regs.r15,
        _ => return None,
    };
    unsafe { bpf_probe_read_kernel(slot) }.ok()
}

#[inline(always)]
fn scalar(plan: &WirePlan, regs: *const pt_regs) -> Option<u64> {
    if plan.operand == CONSTANT {
        return Some(plan.argument);
    }
    let reg = register(regs, plan.register)?;
    if plan.operand == REGISTER {
        return Some(reg);
    }
    if plan.operand == REGISTER_BIT {
        return Some(reg & 1);
    }
    let address = reg.checked_add_signed(plan.argument as i64)?;
    if plan.operand == REGISTER_VALUE {
        return Some(address);
    }
    if plan.operand != MEMORY || !can_read(plan) {
        return None;
    }
    unsafe {
        match plan.width {
            1 => bpf_probe_read_user(address as *const u8)
                .ok()
                .map(u64::from),
            2 => bpf_probe_read_user(address as *const u16)
                .ok()
                .map(u64::from),
            4 => bpf_probe_read_user(address as *const u32)
                .ok()
                .map(u64::from),
            8 => bpf_probe_read_user(address as *const u64).ok(),
            _ => None,
        }
    }
}

#[inline(always)]
fn can_read(plan: &WirePlan) -> bool {
    REVOKED.get(0) == Some(&0) && unsafe { bpf_ktime_get_ns() } < plan.deadline_ns
}

#[inline(always)]
fn c_string(plan: &WirePlan, regs: *const pt_regs, data: &mut [u8; 256]) -> Option<(u8, u16)> {
    let ptr = scalar(plan, regs)?;
    if !can_read(plan) {
        return None;
    }
    // The string helper may synthesize its final NUL. Use only the guaranteed
    // prefix, then examine the final two authorized bytes individually if needed.
    let prefix =
        unsafe { bpf_probe_read_user_str_bytes(ptr as *const u8, &mut data[..255]) }.ok()?;
    if prefix.len() < 254 {
        return Some((CAPTURED, prefix.len() as u16 + 1));
    }
    for i in [254, 255] {
        if !can_read(plan) {
            return None;
        }
        let byte =
            unsafe { bpf_probe_read_user::<u8>(ptr.checked_add(i as u64)? as *const u8) }.ok()?;
        data[i] = byte;
        if byte == 0 {
            return Some((CAPTURED, i as u16 + 1));
        }
    }
    Some((TRUNCATED, 0))
}

#[inline(always)]
fn emit(plan: &WirePlan, regs: *const pt_regs, duration: Option<u64>, now: u64) -> Option<()> {
    // A successful pop atomically consumes one host-approved ticket across all CPUs.
    let ticket = TICKETS.pop().ok()??;
    if ticket >= u32::from(plan.max_events) {
        return None;
    }
    let completed = COUNTS.get_ptr_mut(0)?;
    let drops = COUNTS.get_ptr_mut(1)?;
    let Some(mut slot) = EVENTS.reserve::<RawEvent>(0) else {
        unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(drops, 1u64) };
        unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(completed, 1u64) };
        return None;
    };
    let event = slot.write(RawEvent {
        session_id: plan.session_id,
        timestamp_ns: now,
        duration_ns: duration.unwrap_or_default(),
        version: VERSION,
        status: READ_FAILED,
        reserved: 0,
        len: 0,
        data: [0; 256],
    });
    // The monotonic clock here bounds when the first capture read may start.
    let before_read = unsafe { bpf_ktime_get_ns() };
    if before_read >= plan.deadline_ns || REVOKED.get(0) != Some(&0) {
        slot.discard(0);
        unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(drops, 1u64) };
        unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(completed, 1u64) };
        return None;
    }
    event.timestamp_ns = before_read;
    if plan.mode == RETURN && duration.is_none() {
        event.status = UNMATCHED;
    } else if plan.mode == C_STRING {
        if let Some((status, len)) = c_string(plan, regs, &mut event.data) {
            event.status = status;
            event.len = len;
        }
    } else if let Some(value) = scalar(plan, regs) {
        // High register bytes are outside the authorized scalar.
        let bits = match plan.width {
            1 => value & 0xff,
            2 => value & 0xffff,
            4 => value & 0xffff_ffff,
            8 => value,
            _ => 0,
        };
        event.data[..8].copy_from_slice(&bits.to_le_bytes());
        event.len = u16::from(plan.width);
        event.status = CAPTURED;
    }
    slot.submit(0);
    unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(completed, 1u64) };
    Some(())
}

#[uprobe(multi)]
pub fn observe(ctx: ProbeContext) -> u32 {
    if let Some(plan) = PLAN.get(0) {
        if plan.mode != RETURN && !sampled(plan) {
            return 0;
        }
        let now = unsafe { bpf_ktime_get_ns() };
        let thread = bpf_get_current_pid_tgid();
        if allowed(plan, now, thread) {
            if plan.mode == RETURN {
                // Keep the outer frame across recursion. Its return stack pointer identifies it.
                let sp = unsafe { (*ctx.regs).rsp };
                let previous = CALLS.get_ptr(&thread).map(|p| unsafe { (*p)[1] });
                if previous.is_none_or(|old| sp >= old) {
                    let _ = CALLS.insert(&thread, &[now, sp], 0);
                }
            } else {
                let _ = emit(plan, ctx.regs, None, now);
            }
        }
    }
    0
}

#[uretprobe(multi)]
pub fn observe_return(ctx: RetProbeContext) -> u32 {
    if let Some(plan) = PLAN.get(0) {
        let now = unsafe { bpf_ktime_get_ns() };
        let thread = bpf_get_current_pid_tgid();
        if plan.mode == RETURN && allowed(plan, now, thread) {
            let sp = unsafe { (*ctx.regs).rsp };
            let duration = CALLS.get_ptr(&thread).and_then(|p| {
                let [start, entry_sp] = unsafe { *p };
                if entry_sp.checked_add(8) == Some(sp) {
                    let _ = CALLS.remove(&thread);
                    now.checked_sub(start)
                } else {
                    None
                }
            });
            if sampled(plan) {
                let _ = emit(plan, ctx.regs, duration, now);
            }
        }
    }
    0
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
