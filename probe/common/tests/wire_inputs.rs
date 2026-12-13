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
            matches!(v, SCALAR | RETURN | C_STRING | MEMBER)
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
                reserved: [v; 2],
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
    let builtin = WirePlan {
        builtin_tid: 1,
        ..scalar
    };
    assert!(builtin.valid());
    assert!(
        !WirePlan {
            builtin_tid: 2,
            ..scalar
        }
        .valid()
    );
    assert!(
        !WirePlan {
            width: 4,
            ..builtin
        }
        .valid()
    );
    let mut marker = RawEvent { len: 12, ..event };
    assert!(!marker.valid(&builtin));
    marker.data[8..12].copy_from_slice(&42u32.to_le_bytes());
    assert_eq!(marker.marker_tid(), 42);
    assert!(marker.valid(&builtin));
    assert!(!marker.valid(&scalar));
    assert!(!RawEvent { len: 8, ..marker }.valid(&builtin));
    marker.data[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!marker.valid(&builtin));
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
    for version in [0, 1, VERSION - 1, VERSION + 1, u32::MAX] {
        assert!(!WirePlan { version, ..plan }.valid());
        assert!(!RawEvent { version, ..event }.valid(&plan));
    }
    assert_eq!(core::mem::offset_of!(WirePlan, version), 40);
    // Version 4 retains the sampling and identity offsets from v3.
    assert_eq!(VERSION, 5);
    assert_eq!(core::mem::offset_of!(WirePlan, sample_rate), 54);
    assert_eq!(core::mem::offset_of!(WirePlan, start_ticks), 64);
    assert_eq!(core::mem::offset_of!(RawEvent, version), 24);
}

#[test]
fn member_reads_only_pointer_slots_before_the_leaf() {
    let mut plan = WirePlan {
        session_id: 1,
        started_ns: 1,
        deadline_ns: 2,
        file_offset: 1,
        version: VERSION,
        pid: 1,
        max_events: 1,
        sample_rate: 1,
        operand: REGISTER,
        leader_offset: 8,
        start_offset: 16,
        mode: MEMBER,
        width: 4,
        link_count: 2,
        links: [8, 16, 0],
        offset: 12,
        ..Default::default()
    };
    assert!(plan.valid());
    let mut reads = Vec::new();
    assert_eq!(
        member_address(&plan, 100, |address| {
            reads.push(address);
            match address {
                108 => Some(200),
                216 => Some(300),
                _ => panic!("unexpected adjacent field read"),
            }
        }),
        Ok(312)
    );
    assert_eq!(reads, [108, 216]);
    assert_eq!(
        member_address(&plan, 0, |_| panic!("null root")),
        Err(NULL_POINTER)
    );
    assert_eq!(
        member_address(&plan, u64::MAX - 12, |_| panic!("wrapping pointer slot")),
        Err(ADDRESS_OVERFLOW)
    );
    assert_eq!(member_address(&plan, 100, |_| Some(0)), Err(NULL_POINTER));
    assert_eq!(member_address(&plan, 100, |_| Some(100)), Err(CYCLE));
    plan.link_count = 0;
    assert_eq!(
        member_address(&plan, u64::MAX - 13, |_| panic!("no links")),
        Err(ADDRESS_OVERFLOW)
    );
    plan.link_count = 4;
    assert!(!plan.valid());
}

#[test]
fn vector_layout_and_payload_must_agree() {
    let plan = WirePlan {
        version: VERSION,
        session_id: 1,
        pid: 1,
        started_ns: 1,
        deadline_ns: 2,
        file_offset: 1,
        max_events: 1,
        sample_rate: 1,
        register: 5,
        operand: REGISTER,
        leader_offset: 8,
        start_offset: 16,
        mode: VECTOR,
        width: 4,
        has_capacity: 1,
        capacity_offset: 0,
        data_offset: 8,
        length_offset: 16,
        ..Default::default()
    };
    assert!(plan.valid());
    for invalid in [
        WirePlan {
            has_capacity: 0,
            ..plan
        },
        WirePlan {
            capacity_offset: 1,
            ..plan
        },
        WirePlan {
            length_offset: 9,
            ..plan
        },
        WirePlan {
            link_count: 4,
            ..plan
        },
    ] {
        assert!(!invalid.valid());
    }
    let event = RawEvent {
        version: VERSION,
        session_id: 1,
        timestamp_ns: 1,
        duration_ns: 0,
        reserved: 0,
        status: CAPTURED,
        len: 0,
        data: [0; 256],
    };
    for len in 0..=257 {
        assert_eq!(
            RawEvent { len, ..event }.valid(&plan),
            len <= 64 && len % 4 == 0
        );
    }
}

#[test]
fn condition_ordering_at_every_width() {
    for width in [1, 2, 4, 8] {
        let half = 1i128 << (width * 8 - 1);
        for signed in [0, 1] {
            let values: &[i128] = if signed == 1 {
                &[-half, -1, 0, half - 1]
            } else {
                &[0, 2 * half - 1]
            };
            for &a in values {
                for &b in values {
                    for (op, expected) in [a == b, a != b, a < b, a <= b, a > b, a >= b]
                        .into_iter()
                        .enumerate()
                    {
                        let plan = WirePlan {
                            width,
                            signed,
                            constant: b as u64,
                            operator: op as u8 + 1,
                            ..Default::default()
                        };
                        let dirty = (a as u64) | !((half * 2 - 1) as u64);
                        assert_eq!(plan.matches(dirty), expected, "{width} {a} {op} {b}");
                    }
                }
            }
        }
    }
}
