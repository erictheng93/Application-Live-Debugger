//! Internal little-endian wire format. All padding is explicit.
#![no_std]

pub const VERSION: u32 = 1;
pub const REGISTER: u8 = 1;
pub const MEMORY: u8 = 2;
pub const REGISTER_VALUE: u8 = 3;
pub const CONSTANT: u8 = 4;
pub const REGISTER_BIT: u8 = 5;
pub const SCALAR: u8 = 1;
pub const RETURN: u8 = 2;
pub const C_STRING: u8 = 3;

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
    pub sample_percent: u8,
    pub width: u8,
    pub register: u8,
    pub operand: u8,
    pub mode: u8,
    pub reserved: [u8; 6],
}

impl WirePlan {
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
            && self.sample_percent > 0
            && self.sample_percent <= 100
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
            && match self.mode {
                SCALAR => true,
                RETURN => self.operand == REGISTER && self.register == 0,
                C_STRING => self.width == 8 && matches!(self.operand, REGISTER | MEMORY),
                _ => false,
            }
            && self.reserved == [0; 6]
    }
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
    pub fn valid(&self, plan: &WirePlan) -> bool {
        self.version == VERSION
            && self.reserved == 0
            && self.session_id == plan.session_id
            && self.timestamp_ns >= plan.started_ns
            && self.timestamp_ns < plan.deadline_ns
            && match self.status {
                CAPTURED if plan.mode == C_STRING => {
                    self.len > 0 && self.len <= 256 && self.data[self.len as usize - 1] == 0
                }
                CAPTURED => self.len == u16::from(plan.width),
                READ_FAILED | UNMATCHED | TRUNCATED => self.len == 0,
                _ => false,
            }
    }
}

#[cfg(all(feature = "host", target_os = "linux"))]
unsafe impl aya::Pod for WirePlan {}
#[cfg(all(feature = "host", target_os = "linux"))]
unsafe impl aya::Pod for RawEvent {}

const _: () = assert!(core::mem::size_of::<WirePlan>() == 64);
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
            sample_percent: 1,
            width: 8,
            mode: SCALAR,
            operand: REGISTER,
            ..Default::default()
        };
        assert!(base.valid());
        for p in [
            WirePlan {
                deadline_ns: base.deadline_ns + 1,
                ..base
            },
            WirePlan {
                max_events: 101,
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
        ] {
            assert!(!p.valid());
        }
    }
}
