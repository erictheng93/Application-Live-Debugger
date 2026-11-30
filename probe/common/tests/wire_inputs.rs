//! Exhaust the narrow integer fields on the serialization boundary.
use ald_probe_wire::*;

#[test]
fn mutated_plans_and_events_enforce_wire_limits() {
    let scalar = WirePlan {
        session_id: 7,
        started_ns: 1,
        deadline_ns: 1_000_000_001,
        file_offset: 44,
        version: VERSION,
        pid: 10,
        uid: 1000,
        mode: SCALAR,
        operand: REGISTER,
        max_events: 100,
        sample_percent: 1,
        width: 8,
        ..WirePlan::default()
    };
    for v in 0..=u8::MAX {
        assert_eq!(
            WirePlan {
                max_events: v,
                ..scalar
            }
            .valid(),
            (1..=100).contains(&v)
        );
        assert_eq!(
            WirePlan {
                sample_percent: v,
                ..scalar
            }
            .valid(),
            (1..=100).contains(&v)
        );
        assert_eq!(
            WirePlan {
                register: v,
                ..scalar
            }
            .valid(),
            v < 16
        );
        assert_eq!(
            WirePlan { width: v, ..scalar }.valid(),
            matches!(v, 1 | 2 | 4 | 8)
        );
        assert_eq!(
            WirePlan { mode: v, ..scalar }.valid(),
            matches!(v, SCALAR | RETURN | C_STRING)
        );
        assert_eq!(
            WirePlan {
                operand: REGISTER_BIT,
                width: v,
                ..scalar
            }
            .valid(),
            v == 1
        );
        assert_eq!(
            WirePlan {
                reserved: [v; 6],
                ..scalar
            }
            .valid(),
            v == 0
        );
    }
    let string = WirePlan {
        mode: C_STRING,
        ..scalar
    };
    let event = RawEvent {
        session_id: 7,
        timestamp_ns: 1,
        duration_ns: 0,
        version: VERSION,
        status: CAPTURED,
        reserved: 0,
        len: 1,
        data: [0; 256],
    };
    for len in 0..=u16::MAX {
        let mutated = RawEvent { len, ..event };
        assert_eq!(mutated.valid(&string), (1..=256).contains(&len));
        assert_eq!(mutated.valid(&scalar), len == 8);
    }
    for bit in 0..64 {
        assert!(
            !RawEvent {
                session_id: event.session_id ^ (1 << bit),
                ..event
            }
            .valid(&string)
        );
    }
    for timestamp_ns in [0, scalar.deadline_ns, u64::MAX] {
        assert!(
            !RawEvent {
                timestamp_ns,
                ..event
            }
            .valid(&string)
        );
    }
}
