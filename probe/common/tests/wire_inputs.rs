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
        sample_rate: 100,
        width: 8,
        leader_offset: 2336,
        start_offset: 3232,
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
                reserved: [v; 5],
                ..scalar
            }
            .valid(),
            v == 0
        );
    }
    for v in 0..=u16::MAX {
        assert_eq!(
            WirePlan {
                sample_rate: v,
                ..scalar
            }
            .valid(),
            (1..=SAMPLE_ALL).contains(&v)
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
        let mut data = [0; 256];
        if let Some(text) = data.get_mut(..usize::from(len).saturating_sub(1)) {
            text.fill(b'x');
        }
        let mutated = RawEvent { len, data, ..event };
        // 256 bytes would include a NUL the helper may have synthesized at its limit.
        assert_eq!(mutated.valid(&string), (1..=255).contains(&len));
        assert_eq!(RawEvent { len, ..event }.valid(&scalar), len == 8);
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

#[test]
fn events_must_match_the_plan_mode_and_carry_no_stray_bytes() {
    let plan = |mode, operand| WirePlan {
        session_id: 7,
        started_ns: 100,
        deadline_ns: 1_000_000_100,
        file_offset: 44,
        version: VERSION,
        pid: 10,
        mode,
        operand,
        max_events: 1,
        sample_rate: SAMPLE_ALL,
        width: 8,
        leader_offset: 8,
        start_offset: 16,
        ..WirePlan::default()
    };
    let (scalar, ret, string) = (
        plan(SCALAR, MEMORY),
        plan(RETURN, REGISTER),
        plan(C_STRING, MEMORY),
    );
    assert!(scalar.valid() && ret.valid() && string.valid());
    let empty = RawEvent {
        session_id: 7,
        timestamp_ns: 600,
        duration_ns: 0,
        version: VERSION,
        status: READ_FAILED,
        reserved: 0,
        len: 0,
        data: [0; 256],
    };
    let with = |status, duration_ns| RawEvent {
        status,
        duration_ns,
        ..empty
    };
    for (event, plan, ok) in [
        (with(READ_FAILED, 0), &scalar, true),
        (with(READ_FAILED, 0), &string, true),
        (with(READ_FAILED, 0), &ret, true),
        (with(UNMATCHED, 0), &ret, true),
        (with(UNMATCHED, 0), &scalar, false),
        (with(UNMATCHED, 0), &string, false),
        (with(UNMATCHED, 5), &ret, false),
        (with(TRUNCATED, 0), &string, true),
        (with(TRUNCATED, 0), &scalar, false),
        (with(TRUNCATED, 0), &ret, false),
        (with(READ_FAILED, 1), &scalar, false),
        (with(READ_FAILED, 1), &string, false),
        // A matched return must have entered after the session started.
        (with(READ_FAILED, 500), &ret, true),
        (with(READ_FAILED, 501), &ret, false),
        (with(READ_FAILED, u64::MAX), &ret, false),
    ] {
        assert_eq!(event.valid(plan), ok, "{} {}", event.status, plan.mode);
    }
    let mut leaked = with(TRUNCATED, 0);
    leaked.data[0] = b'x';
    assert!(!leaked.valid(&string));
    leaked.status = READ_FAILED;
    assert!(!leaked.valid(&scalar));
    let mut value = RawEvent {
        status: CAPTURED,
        len: 4,
        ..empty
    };
    let narrow = WirePlan { width: 4, ..scalar };
    assert!(value.valid(&narrow));
    value.data[4] = 1;
    assert!(!value.valid(&narrow));
    let mut text = RawEvent {
        status: CAPTURED,
        len: 3,
        ..empty
    };
    text.data[..2].copy_from_slice(b"ok");
    assert!(text.valid(&string));
    text.data[0] = 0;
    assert!(!text.valid(&string), "interior NUL");
    text.data[0] = b'o';
    text.data[3] = b'!';
    assert!(!text.valid(&string), "bytes after the terminator");
}

#[test]
fn other_wire_versions_are_rejected_on_both_sides() {
    let plan = WirePlan {
        session_id: 7,
        started_ns: 1,
        deadline_ns: 2,
        file_offset: 44,
        version: VERSION,
        pid: 10,
        mode: SCALAR,
        operand: REGISTER,
        max_events: 1,
        sample_rate: SAMPLE_ALL,
        width: 8,
        leader_offset: 8,
        start_offset: 16,
        ..WirePlan::default()
    };
    let event = RawEvent {
        session_id: 7,
        timestamp_ns: 1,
        duration_ns: 0,
        version: VERSION,
        status: READ_FAILED,
        reserved: 0,
        len: 0,
        data: [0; 256],
    };
    assert!(plan.valid() && event.valid(&plan));
    // The BPF object runs this same plan check, so a mismatched host and object never capture.
    for version in [0, 1, VERSION + 1, u32::MAX] {
        assert!(!WirePlan { version, ..plan }.valid());
        assert!(!RawEvent { version, ..event }.valid(&plan));
    }
    assert_eq!(core::mem::offset_of!(WirePlan, version), 40);
    // Version 3 carries the sampling rate as a u16 in units of 0.01%.
    assert_eq!(VERSION, 3);
    assert_eq!(core::mem::offset_of!(WirePlan, sample_rate), 54);
    assert_eq!(core::mem::offset_of!(WirePlan, start_ticks), 64);
    assert_eq!(core::mem::offset_of!(RawEvent, version), 24);
}
