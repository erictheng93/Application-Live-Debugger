//! Agent-internal API. Plans originate in authenticated host policy and DWARF resolution.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
use ald_probe_wire::*;
pub use ald_probe_wire::{CAPTURED, READ_FAILED, RawEvent, TRUNCATED, UNMATCHED};

#[derive(Clone, Copy)]
pub enum Operand {
    Register(u16),
    RegisterBit(u16),
    RegisterAddress { register: u16, displacement: i64 },
    RegisterValue { register: u16, displacement: i64 },
    Constant(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Scalar,
    Return,
    CString,
}

#[derive(Clone, Copy)]
pub struct Plan {
    pub session_id: u64,
    pub pid: u32,
    pub uid: u32,
    pub file_offset: u64,
    pub duration_seconds: u8,
    pub max_events: u8,
    pub sample_percent: u8,
    pub width: u8,
    pub operand: Operand,
    pub mode: Mode,
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl Plan {
    fn wire(self, now: u64) -> Result<WirePlan, &'static str> {
        let (operand, reg, argument) = match self.operand {
            Operand::Register(r) => (REGISTER, r, 0),
            Operand::RegisterBit(r) => (REGISTER_BIT, r, 0),
            Operand::RegisterAddress {
                register,
                displacement,
            } => (MEMORY, register, displacement as u64),
            Operand::RegisterValue {
                register,
                displacement,
            } => (REGISTER_VALUE, register, displacement as u64),
            Operand::Constant(v) => (CONSTANT, 0, v),
        };
        let w = WirePlan {
            version: VERSION,
            session_id: self.session_id,
            pid: self.pid,
            uid: self.uid,
            file_offset: self.file_offset,
            started_ns: now,
            deadline_ns: now
                .checked_add(u64::from(self.duration_seconds) * 1_000_000_000)
                .ok_or("invalid_plan")?,
            max_events: self.max_events,
            sample_percent: self.sample_percent,
            width: self.width,
            operand,
            register: reg.try_into().map_err(|_| "invalid_plan")?,
            argument,
            mode: match self.mode {
                Mode::Scalar => SCALAR,
                Mode::Return => RETURN,
                Mode::CString => C_STRING,
            },
            reserved: [0; 6],
        };
        if !w.valid() {
            return Err("invalid_plan");
        }
        Ok(w)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::Session;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kernel;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use kernel::verify_kernel;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_register_truncation() {
        let plan = Plan {
            session_id: 1,
            pid: 1,
            uid: 1,
            file_offset: 1,
            duration_seconds: 1,
            max_events: 1,
            sample_percent: 1,
            width: 4,
            mode: Mode::Scalar,
            operand: Operand::Register(256),
        };
        assert_eq!(plan.wire(10).err(), Some("invalid_plan"));
    }
}
