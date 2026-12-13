//! Agent-internal API. Plans originate in authenticated host policy and DWARF resolution.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
use ald_probe_wire::*;
pub use ald_probe_wire::{
    ADDRESS_OVERFLOW, CAPTURED, CYCLE, NULL_POINTER, READ_FAILED, RawEvent, TRUNCATED, UNMATCHED,
};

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
    BuiltinScalar,
    Return,
    CString,
    Member {
        links: [u16; 3],
        count: u8,
        offset: u16,
        sequence: Sequence,
        data_offset: u16,
        length_offset: u16,
        capacity_offset: Option<u16>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sequence {
    Scalar,
    Text,
    Vector,
}

#[derive(Clone, Copy)]
pub struct Condition {
    pub operator: u8,
    pub signed: bool,
    pub constant: u64,
}

#[derive(Clone, Copy)]
pub struct Plan<'a> {
    pub condition: Option<Condition>,
    pub session_id: u64,
    pub pid: u32,
    pub uid: u32,
    /// The approved incarnation's starttime field from /proc/PID/stat (init time namespace).
    pub start_time_ticks: u64,
    pub file_offset: u64,
    /// Sorted, verified ELF file offsets of reachable return instructions.
    pub return_offsets: &'a [u64],
    pub duration_seconds: u8,
    pub max_events: u8,
    /// Units of 0.01%: 1 is 0.01%, 10_000 is every hit.
    pub sample_rate: u16,
    pub width: u8,
    pub operand: Operand,
    pub mode: Mode,
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl Plan<'_> {
    fn wire(self, now: u64, task: TaskLayout) -> Result<WirePlan, &'static str> {
        if (self.mode == Mode::Return) == self.return_offsets.is_empty()
            || self.return_offsets.len() > 64
            || self.return_offsets.contains(&0)
            || self.return_offsets.contains(&self.file_offset)
            || self.return_offsets.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("invalid_plan");
        }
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
        let mut w = WirePlan {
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
            sample_rate: self.sample_rate,
            width: self.width,
            operand,
            register: reg.try_into().map_err(|_| "invalid_plan")?,
            argument,
            mode: match self.mode {
                Mode::Scalar | Mode::BuiltinScalar => SCALAR,
                Mode::Return => RETURN,
                Mode::CString => C_STRING,
                Mode::Member { sequence, .. } => match sequence {
                    Sequence::Scalar => MEMBER,
                    Sequence::Text => TEXT,
                    Sequence::Vector => VECTOR,
                },
            },
            builtin_tid: u8::from(self.mode == Mode::BuiltinScalar),
            start_ticks: self.start_time_ticks,
            leader_offset: task.leader,
            start_offset: task.start,
            ..WirePlan::default()
        };
        if let Mode::Member {
            links,
            count,
            offset,
            sequence: _,
            data_offset,
            length_offset,
            capacity_offset,
        } = self.mode
        {
            w.links = links;
            w.link_count = count;
            w.offset = offset;
            w.data_offset = data_offset;
            w.length_offset = length_offset;
            w.has_capacity = u8::from(capacity_offset.is_some());
            w.capacity_offset = capacity_offset.unwrap_or_default();
        }
        if let Some(c) = self.condition {
            if c.operator == 0 {
                return Err("invalid_plan");
            }
            w.operator = c.operator;
            w.signed = c.signed.into();
            w.constant = c.constant;
        }
        if !w.valid() {
            return Err("invalid_plan");
        }
        Ok(w)
    }
}

/// BTF offsets in task_struct of group_leader and start_boottime.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy)]
struct TaskLayout {
    leader: u32,
    start: u32,
}

/// Through 6.6.34, and in 6.7-6.9 (EOL, fixed only late in 6.9.y), uprobe_prog_run
/// checks `current != link->task`, so a PID-filtered uprobe_multi program silently
/// misses every thread but the one owning the PID. 6.6.35 and 6.10 check the mm.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn thread_filter_fixed(release: &str) -> bool {
    let mut parts = release.split(['.', '-', '+']);
    let mut next = || parts.next().and_then(|n| n.parse::<u32>().ok());
    match (next(), next(), next().unwrap_or(0)) {
        (Some(6), Some(6), patch) => patch >= 35,
        (Some(6), Some(minor), _) => minor >= 10,
        (Some(major), Some(_), _) => major > 6,
        _ => false,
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
    fn test_plan() -> Plan<'static> {
        Plan {
            session_id: 1,
            pid: 1,
            uid: 1,
            start_time_ticks: 1,
            file_offset: 1,
            return_offsets: &[],
            duration_seconds: 1,
            max_events: 1,
            condition: None,
            sample_rate: 100,
            width: 4,
            mode: Mode::Scalar,
            operand: Operand::Register(0),
        }
    }

    #[test]
    fn validates_return_sites_before_attachment() {
        let task = TaskLayout {
            leader: 8,
            start: 16,
        };
        let plan = Plan {
            mode: Mode::Return,
            ..test_plan()
        };
        let full: Vec<_> = (2..=65).collect();
        assert!(
            Plan {
                return_offsets: &full,
                ..plan
            }
            .wire(10, task)
            .is_ok()
        );
        let too_many: Vec<_> = (2..=66).collect();
        for offsets in [&[][..], &[1], &[0, 2], &[2, 2], &[3, 2], &too_many] {
            assert_eq!(
                Plan {
                    return_offsets: offsets,
                    ..plan
                }
                .wire(10, task)
                .err(),
                Some("invalid_plan")
            );
        }
        assert!(
            Plan {
                return_offsets: &[2],
                ..test_plan()
            }
            .wire(10, task)
            .is_err()
        );
    }

    #[test]
    fn rejects_register_truncation() {
        let plan = Plan {
            operand: Operand::Register(256),
            ..test_plan()
        };
        let task = TaskLayout {
            leader: 8,
            start: 16,
        };
        assert_eq!(plan.wire(10, task).err(), Some("invalid_plan"));
        let plan = Plan {
            operand: Operand::Register(5),
            ..plan
        };
        assert!(plan.wire(10, task).is_ok());
        assert!(plan.wire(10, TaskLayout { leader: 0, ..task }).is_err());
    }

    #[test]
    fn rejects_kernels_without_the_thread_filter_fix() {
        for (release, ok) in [
            ("6.6.0", false),
            ("6.6", false),
            ("6.6.34", false),
            ("6.6.35", true),
            ("6.6.142-0-virt", true),
            ("6.7.12", false),
            ("6.9.12-arch1", false),
            ("6.10.0", true),
            ("6.12.1-generic", true),
            ("7.0.0", true),
            ("5.15.200", false),
            ("6.6.x", false),
            ("", false),
        ] {
            assert_eq!(thread_filter_fixed(release), ok, "{release}");
        }
    }
}
