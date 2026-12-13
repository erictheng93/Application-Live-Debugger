//! Internal little-endian wire format. All padding is explicit.
#![no_std]

pub const VERSION: u32 = 5;
/// Sampling is in units of 0.01%: 1 is 0.01%, 10_000 is every hit.
pub const SAMPLE_ALL: u16 = 10_000;
/// Linux reports /proc/PID/stat starttime in USER_HZ ticks (100 on x86-64).
pub const NS_PER_TICK: u64 = 10_000_000;
pub const REGISTER: u8 = 1;
pub const MEMORY: u8 = 2;
pub const REGISTER_VALUE: u8 = 3;
pub const CONSTANT: u8 = 4;
pub const REGISTER_BIT: u8 = 5;
pub const SCALAR: u8 = 1;
pub const RETURN: u8 = 2;
pub const C_STRING: u8 = 3;

pub const MEMBER: u8 = 4;
pub const TEXT: u8 = 5;
pub const VECTOR: u8 = 6;
pub const NULL_POINTER: u8 = 4;
pub const ADDRESS_OVERFLOW: u8 = 5;
pub const CYCLE: u8 = 6;

pub const CAPTURED: u8 = 0;
pub const READ_FAILED: u8 = 1;
pub const TRUNCATED: u8 = 2;
pub const UNMATCHED: u8 = 3;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct WirePlan {
    pub session_id: u64,
    pub started_ns: u64,
    pub deadline_ns: u64,
    pub file_offset: u64,
    pub argument: u64,
    pub version: u32,
    pub pid: u32,
    pub uid: u32,
    pub max_events: u8,
    pub width: u8,
    /// Sampling rate in units of 0.01% (1..=SAMPLE_ALL).
    pub sample_rate: u16,
    pub register: u8,
    pub operand: u8,
    pub mode: u8,
    /// Include kernel TID after the eight-byte builtin marker on a successful capture.
    pub builtin_tid: u8,
    pub operator: u8,
    pub signed: u8,
    pub reserved: [u8; 2],
    /// Thread-group start time in /proc/PID/stat ticks, checked in BPF on every hit.
    pub start_ticks: u64,
    /// BTF-verified offsets of task_struct.group_leader and task_struct.start_boottime.
    pub leader_offset: u32,
    pub start_offset: u32,
    pub links: [u16; 3],
    pub offset: u16,
    pub data_offset: u16,
    pub length_offset: u16,
    pub link_count: u8,
    pub has_capacity: u8,
    pub capacity_offset: u16,
    pub constant: u64,
}

impl WirePlan {
    // Truncate high register bits and bias the sign bit for unsigned ordering.
    #[inline(always)]
    pub fn matches(&self, value: u64) -> bool {
        let (mask, sign) = match self.width {
            1 => (0xff, 0x80),
            2 => (0xffff, 0x8000),
            4 => (0xffff_ffff, 0x8000_0000),
            8 => (u64::MAX, 1 << 63),
            _ => return false,
        };
        let bias = if self.signed == 1 { sign } else { 0 };
        let a = (value & mask) ^ bias;
        let b = (self.constant & mask) ^ bias;
        match self.operator {
            1 => a == b,
            2 => a != b,
            3 => a < b,
            4 => a <= b,
            5 => a > b,
            6 => a >= b,
            _ => false,
        }
    }

    #[inline(always)]
    pub fn valid(&self) -> bool {
        self.version == VERSION
            && self.session_id != 0
            && self.pid > 0
            && self.deadline_ns > self.started_ns
            && self.deadline_ns - self.started_ns <= 30_000_000_000
            && self.file_offset != 0
            && self.max_events > 0
            && self.max_events <= 100
            && self.sample_rate > 0
            && self.sample_rate <= SAMPLE_ALL
            && matches!(self.width, 1 | 2 | 4 | 8)
            && self.register < 16
            && matches!(
                self.operand,
                REGISTER | MEMORY | REGISTER_VALUE | CONSTANT | REGISTER_BIT
            )
            && (!matches!(self.operand, REGISTER | REGISTER_BIT) || self.argument == 0)
            && (self.operand != REGISTER_BIT || self.width == 1 && self.mode == SCALAR)
            && (self.operand != CONSTANT || self.register == 0)
            && (!matches!(self.operand, MEMORY | REGISTER_VALUE)
                || (self.argument as i64).unsigned_abs() <= 65536)
            && self.link_count <= 3
            && match self.has_capacity {
                0 => self.capacity_offset == 0 && self.mode != VECTOR,
                1 => {
                    matches!(self.mode, TEXT | VECTOR)
                        && self.capacity_offset.abs_diff(self.data_offset) >= 8
                        && self.capacity_offset.abs_diff(self.length_offset) >= 8
                }
                _ => false,
            }
            && (self.mode >= MEMBER || self.link_count == 0 && self.offset == 0)
            && (matches!(self.mode, TEXT | VECTOR)
                || self.data_offset == 0 && self.length_offset == 0)
            && match self.mode {
                MEMBER | TEXT | VECTOR => {
                    matches!(self.operand, REGISTER | MEMORY | REGISTER_VALUE)
                        && (self.mode == MEMBER
                            || self.data_offset.abs_diff(self.length_offset) >= 8)
                        && (self.mode != TEXT || self.width == 1)
                        && (self.mode != VECTOR || self.width >= 2)
                }
                SCALAR => true,
                RETURN => self.operand == REGISTER && self.register == 0,
                C_STRING => self.width == 8 && matches!(self.operand, REGISTER | MEMORY),
                _ => false,
            }
            && (self.builtin_tid == 0
                || self.builtin_tid == 1 && self.mode == SCALAR && self.width == 8)
            && self.reserved == [0; 2]
            && match self.operator {
                0 => self.signed == 0 && self.constant == 0,
                1..=6 => {
                    self.signed <= 1
                        && self.builtin_tid == 0
                        && matches!(self.mode, SCALAR | MEMBER)
                }
                _ => false,
            }
            && task_offset(self.leader_offset)
            && task_offset(self.start_offset)
    }
}

#[inline(always)]
pub fn checked_address(base: u64, offset: u16, width: u16) -> Result<u64, u8> {
    if base == 0 {
        return Err(NULL_POINTER);
    }
    let address = base
        .checked_add(u64::from(offset))
        .ok_or(ADDRESS_OVERFLOW)?;
    address
        .checked_add(u64::from(width.saturating_sub(1)))
        .ok_or(ADDRESS_OVERFLOW)?;
    Ok(address)
}

/// At most three pointer reads. The caller supplies only a checked word-read helper.
#[inline(always)]
pub fn member_address(
    plan: &WirePlan,
    root: u64,
    mut read: impl FnMut(u64) -> Option<u64>,
) -> Result<u64, u8> {
    let mut current = root;
    let mut history = [root, 0, 0];
    for index in 0..3 {
        if index >= usize::from(plan.link_count) {
            break;
        }
        let pointer = read(checked_address(current, plan.links[index], 8)?).ok_or(READ_FAILED)?;
        if pointer == 0 {
            return Err(NULL_POINTER);
        }
        if pointer == root
            || index >= 1 && pointer == history[1]
            || index >= 2 && pointer == history[2]
        {
            return Err(CYCLE);
        }
        if index == 0 {
            history[1] = pointer;
        } else if index == 1 {
            history[2] = pointer;
        }
        current = pointer;
    }
    checked_address(
        current,
        plan.offset,
        if plan.mode == MEMBER {
            u16::from(plan.width)
        } else {
            1
        },
    )
}

#[inline(always)]
fn task_offset(offset: u32) -> bool {
    offset > 0 && offset < 65536 && offset.is_multiple_of(8)
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct RawEvent {
    pub session_id: u64,
    pub timestamp_ns: u64,
    pub duration_ns: u64,
    pub version: u32,
    pub len: u16,
    pub status: u8,
    pub reserved: u8,
    pub data: [u8; 256],
}

impl RawEvent {
    pub fn marker_tid(&self) -> u32 {
        u32::from_le_bytes([self.data[8], self.data[9], self.data[10], self.data[11]])
    }

    /// Events are untrusted input: every field must be consistent with the plan.
    pub fn valid(&self, plan: &WirePlan) -> bool {
        let len = usize::from(self.len);
        let returns = plan.mode == RETURN;
        self.version == VERSION
            && self.reserved == 0
            && self.session_id == plan.session_id
            && self.timestamp_ns >= plan.started_ns
            && self.timestamp_ns < plan.deadline_ns
            // The entry hit was itself inside the session.
            && (if returns {
                self.duration_ns <= self.timestamp_ns - plan.started_ns
            } else {
                self.duration_ns == 0
            })
            && len <= self.data.len()
            && self.data[len..].iter().all(|b| *b == 0)
            && match self.status {
                // Only a NUL the helper found before its 256-byte limit is a real terminator.
                CAPTURED if plan.mode == C_STRING => {
                    (1..=255).contains(&len)
                        && self.data[len - 1] == 0
                        && !self.data[..len - 1].contains(&0)
                }
                CAPTURED if plan.mode == TEXT => true,
                CAPTURED if plan.mode == VECTOR => plan.width >= 2 && len.is_multiple_of(usize::from(plan.width)) && len / usize::from(plan.width) <= 16,
                NULL_POINTER | ADDRESS_OVERFLOW | CYCLE => len == 0 && plan.mode >= MEMBER,
                CAPTURED if plan.builtin_tid == 1 => {
                    len == 12 && self.marker_tid() > 0 && self.marker_tid() <= i32::MAX as u32
                }
                CAPTURED => len == usize::from(plan.width),
                READ_FAILED => len == 0,
                TRUNCATED => len == 0 && matches!(plan.mode,C_STRING|TEXT|VECTOR),
                UNMATCHED => len == 0 && returns && self.duration_ns == 0,
                _ => false,
            }
    }
}

#[cfg(all(feature = "host", target_os = "linux"))]
unsafe impl aya::Pod for WirePlan {}
#[cfg(all(feature = "host", target_os = "linux"))]
unsafe impl aya::Pod for RawEvent {}

const _: () = assert!(core::mem::size_of::<WirePlan>() == 104);
const _: () = assert!(core::mem::offset_of!(WirePlan, sample_rate) == 54);
const _: () = assert!(core::mem::size_of::<RawEvent>() == 288);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_reject_unbounded_reads_and_invalid_limits() {
        let base = WirePlan {
            session_id: 1,
            started_ns: 1,
            deadline_ns: 30_000_000_001,
            file_offset: 1,
            version: VERSION,
            pid: 1,
            max_events: 100,
            sample_rate: 100,
            width: 8,
            mode: SCALAR,
            operand: REGISTER,
            leader_offset: 8,
            start_offset: 16,
            ..Default::default()
        };
        assert!(base.valid());
        let conditional = WirePlan {
            operator: 1,
            ..base
        };
        assert!(conditional.valid());
        for mode in [RETURN, C_STRING, TEXT, VECTOR, MEMBER] {
            let plan = WirePlan {
                mode,
                length_offset: if matches!(mode, TEXT | VECTOR) { 8 } else { 0 },
                width: if mode == TEXT { 1 } else { 8 },
                has_capacity: u8::from(mode == VECTOR),
                capacity_offset: if mode == VECTOR { 16 } else { 0 },
                ..base
            };
            assert!(plan.valid());
            assert_eq!(
                WirePlan {
                    operator: 1,
                    ..plan
                }
                .valid(),
                mode == MEMBER
            );
        }
        for invalid in [
            WirePlan {
                builtin_tid: 1,
                ..conditional
            },
            WirePlan {
                operator: 7,
                ..base
            },
            WirePlan {
                signed: 2,
                ..conditional
            },
            WirePlan { signed: 1, ..base },
            WirePlan {
                constant: 1,
                ..base
            },
        ] {
            assert!(!invalid.valid());
        }
        for p in [
            WirePlan {
                deadline_ns: base.deadline_ns + 1,
                ..base
            },
            WirePlan {
                max_events: 101,
                ..base
            },
            WirePlan {
                sample_rate: 0,
                ..base
            },
            WirePlan {
                sample_rate: SAMPLE_ALL + 1,
                ..base
            },
            WirePlan { width: 16, ..base },
            WirePlan {
                register: 16,
                ..base
            },
            WirePlan {
                mode: C_STRING,
                operand: CONSTANT,
                ..base
            },
            WirePlan {
                mode: RETURN,
                register: 1,
                ..base
            },
            WirePlan {
                operand: MEMORY,
                argument: 65537,
                ..base
            },
            WirePlan {
                version: VERSION - 1,
                ..base
            },
            WirePlan {
                leader_offset: 0,
                ..base
            },
            WirePlan {
                start_offset: 12,
                ..base
            },
        ] {
            assert!(!p.valid());
        }
    }
}
