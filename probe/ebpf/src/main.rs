#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use ald_probe_wire::*;
use aya_ebpf::{
    bindings::pt_regs,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid,
        bpf_get_prandom_u32, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user,
        bpf_probe_read_user_buf, bpf_probe_read_user_str_bytes,
    },
    macros::{kprobe, map, raw_tracepoint, uprobe},
    maps::{Array, LruHashMap, Queue, RingBuf},
    programs::{ProbeContext, RawTracePointContext},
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
static COUNTS: Array<u64> = Array::with_max_entries(3, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(16_384, 0);
#[map]
static CALLS: LruHashMap<[u64; 2], u64> = LruHashMap::with_max_entries(128, 0);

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
        && same_incarnation(plan)
        && now >= plan.started_ns
        && now < plan.deadline_ns
        && ENABLED.get(0) == Some(&1)
        && REVOKED.get(0) == Some(&0)
}

// A reused PID is a different thread group with a different start time.
#[inline(always)]
fn same_incarnation(plan: &WirePlan) -> bool {
    let task = unsafe { bpf_get_current_task() };
    let Ok(leader) = (unsafe {
        bpf_probe_read_kernel((task.wrapping_add(plan.leader_offset.into())) as *const u64)
    }) else {
        return false;
    };
    let Ok(start) = (unsafe {
        bpf_probe_read_kernel((leader.wrapping_add(plan.start_offset.into())) as *const u64)
    }) else {
        return false;
    };
    start / NS_PER_TICK == plan.start_ticks
}

#[inline(always)]
fn sampled(plan: &WirePlan) -> bool {
    plan.sample_rate == SAMPLE_ALL
        || unsafe { bpf_get_prandom_u32() } % u32::from(SAMPLE_ALL) < u32::from(plan.sample_rate)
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
    // DWARF value arithmetic is modulo 2^64; only a dereferenced address must not wrap.
    if plan.operand == REGISTER_VALUE {
        return Some(reg.wrapping_add(plan.argument));
    }
    let address = reg.checked_add_signed(plan.argument as i64)?;
    if plan.operand != MEMORY {
        return None;
    }
    read_integer(plan, address)
}
#[inline(always)]
fn read_integer(plan: &WirePlan, address: u64) -> Option<u64> {
    if !can_read(plan) {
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
    // One helper call. The helper writes a NUL at index 255 when it reaches its limit,
    // so a 255-byte result cannot be told apart from a longer string: report it truncated.
    let text = unsafe { bpf_probe_read_user_str_bytes(ptr as *const u8, data) }.ok()?;
    if text.len() < 255 {
        Some((CAPTURED, text.len() as u16 + 1))
    } else {
        Some((TRUNCATED, 0))
    }
}

#[inline(always)]
fn object_address(plan: &WirePlan, regs: *const pt_regs) -> Result<u64, u8> {
    let reg = register(regs, plan.register).ok_or(READ_FAILED)?;
    let root = reg
        .checked_add_signed(plan.argument as i64)
        .ok_or(ADDRESS_OVERFLOW)?;
    let word = |address| {
        if can_read(plan) {
            unsafe { bpf_probe_read_user(address as *const u64).ok() }
        } else {
            None
        }
    };
    member_address(plan, root, word)
}
#[inline(always)]
fn member(plan: &WirePlan, regs: *const pt_regs, data: &mut [u8; 256]) -> Result<u16, u8> {
    let object = object_address(plan, regs)?;
    let word = |address| {
        if can_read(plan) {
            unsafe { bpf_probe_read_user(address as *const u64).ok() }
        } else {
            None
        }
    };
    let (address, len) = if plan.mode == MEMBER {
        (object, u16::from(plan.width))
    } else {
        let length = word(checked_address(object, plan.length_offset, 8)?).ok_or(READ_FAILED)?;
        if plan.has_capacity != 0 {
            let capacity =
                word(checked_address(object, plan.capacity_offset, 8)?).ok_or(READ_FAILED)?;
            if length > capacity {
                return Err(READ_FAILED);
            }
        }
        if length > if plan.mode == TEXT { 256 } else { 16 } {
            return Err(TRUNCATED);
        }
        if length == 0 {
            return Ok(0);
        }
        let len = length * u64::from(plan.width);
        if len > 256 {
            return Err(TRUNCATED);
        }
        let ptr = word(checked_address(object, plan.data_offset, 8)?).ok_or(READ_FAILED)?;
        (checked_address(ptr, 0, len as u16)?, len as u16)
    };
    if !can_read(plan) {
        return Err(READ_FAILED);
    }
    // Preserve this local bound at the helper call for the Linux 6.6 verifier.
    let len = unsafe { core::ptr::read_volatile(&u32::from(len)) };
    if len == 0 || len > 256 {
        return Err(READ_FAILED);
    }
    unsafe { bpf_probe_read_user_buf(address as *const u8, &mut data[..len as usize]) }
        .map_err(|_| READ_FAILED)?;
    Ok(len as u16)
}

#[inline(always)]
fn emit(
    plan: &WirePlan,
    regs: *const pt_regs,
    duration: Option<u64>,
    now: u64,
    tid: u32,
) -> Option<()> {
    let cached = if plan.operator != 0 {
        let value = if plan.mode == MEMBER {
            object_address(plan, regs)
                .ok()
                .and_then(|address| read_integer(plan, address))
        } else {
            scalar(plan, regs)
        };
        if let Some(bits) = value
            && !plan.matches(bits)
        {
            let unmatched = COUNTS.get_ptr_mut(2)?;
            unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(unmatched, 1u64) };
            return None;
        }
        if !sampled(plan) {
            return None;
        }
        value
    } else {
        None
    };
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
        // Expiry or revocation ends the session; it is not ring data loss.
        slot.discard(0);
        return None;
    }
    event.timestamp_ns = if plan.operator == 0 { before_read } else { now };
    if plan.mode == RETURN && duration.is_none() {
        event.status = UNMATCHED;
    } else if plan.operator == 0 && plan.mode >= MEMBER {
        match member(plan, regs, &mut event.data) {
            Ok(len) => {
                event.status = CAPTURED;
                event.len = len;
            }
            Err(status) => event.status = status,
        }
    } else if plan.mode == C_STRING {
        if let Some((status, len)) = c_string(plan, regs, &mut event.data) {
            event.status = status;
            event.len = len;
        }
    } else if let Some(value) = if plan.operator == 0 {
        scalar(plan, regs)
    } else {
        cached
    } {
        // High register bytes are outside the authorized scalar.
        let bits = match plan.width {
            1 => value & 0xff,
            2 => value & 0xffff,
            4 => value & 0xffff_ffff,
            8 => value,
            _ => 0,
        };
        event.data[..8].copy_from_slice(&bits.to_le_bytes());
        if plan.builtin_tid == 1 {
            event.data[8..12].copy_from_slice(&tid.to_le_bytes());
            event.len = 12;
        } else {
            event.len = u16::from(plan.width);
        }
        event.status = CAPTURED;
    }
    if event.status != CAPTURED {
        // Failed or truncated reads must not carry partial target bytes.
        event.len = 0;
        event.data = [0; 256];
    }
    slot.submit(0);
    unsafe { atomic_xadd::<_, _, { AtomicOrdering::Relaxed }>(completed, 1u64) };
    Some(())
}

#[uprobe(multi)]
pub fn observe(ctx: ProbeContext) -> u32 {
    if let Some(plan) = PLAN.get(0) {
        if plan.mode != RETURN && plan.operator == 0 && !sampled(plan) {
            return 0;
        }
        let now = unsafe { bpf_ktime_get_ns() };
        let thread = bpf_get_current_pid_tgid();
        if allowed(plan, now, thread) {
            if plan.mode == RETURN {
                // The stack slot is distinct at each recursive depth. Reuse after an
                // unwind replaces its timestamp, and untouched slots age out of the LRU.
                let key = [thread, unsafe { (*ctx.regs).rsp }];
                if CALLS.insert(&key, &now, 0).is_err() {
                    let _ = CALLS.remove(&key);
                }
            } else {
                let _ = emit(plan, ctx.regs, None, now, thread as u32);
            }
        }
    }
    0
}

#[uprobe(multi)]
pub fn observe_exit(ctx: ProbeContext) -> u32 {
    if let Some(plan) = PLAN.get(0) {
        let now = unsafe { bpf_ktime_get_ns() };
        let thread = bpf_get_current_pid_tgid();
        if plan.mode == RETURN && allowed(plan, now, thread) {
            // The ordinary probe runs before RET pops the frame's return address.
            let key = [thread, unsafe { (*ctx.regs).rsp }];
            let duration = CALLS.get_ptr(&key).and_then(|p| {
                let start = unsafe { p.read_volatile() };
                // Concurrent LRU eviction can recycle a value slot. Only report a
                // timestamp if this thread still owns the entry at removal.
                CALLS.remove(&key).ok()?;
                now.checked_sub(start)
            });
            if sampled(plan) {
                let _ = emit(plan, ctx.regs, duration, now, thread as u32);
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
