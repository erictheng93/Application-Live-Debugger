//! Isolated kernel acceptance check. Only attaches to this program's spawned child.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod support;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use ald_probe::{CAPTURED, Mode, Operand, Plan, READ_FAILED, Session, TRUNCATED};
    use std::{
        env,
        fs::{self, File},
        hint::black_box,
        io::{BufRead, BufReader, Write},
        num::ParseIntError,
        os::unix::{fs::PermissionsExt, process::CommandExt},
        process::{Command, Stdio},
        time::Duration,
    };

    #[inline(never)]
    #[unsafe(no_mangle)]
    extern "C" fn checked_quantity(quantity: i64) -> i64 {
        black_box(quantity) * 17 + 3
    }

    #[inline(never)]
    extern "C" fn checked_string(text: *const u8) {
        black_box(text);
    }

    #[inline(never)]
    #[unsafe(no_mangle)]
    extern "C" fn checked_recursive(depth: u32) -> u64 {
        if depth == 0 {
            return 1;
        }
        black_box(checked_recursive(black_box(depth - 1))) + u64::from(depth)
    }

    #[inline(never)]
    #[unsafe(no_mangle)]
    fn checked_gate(release: &std::sync::Barrier, entered: &std::sync::mpsc::Sender<()>) -> i64 {
        entered.send(()).unwrap();
        release.wait();
        black_box(17)
    }

    extern "C" fn shared_vm_child(_: *mut libc::c_void) -> libc::c_int {
        black_box(checked_quantity(black_box(5)));
        0
    }

    fn reap(pid: libc::pid_t) {
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }

    fn exhaust_return_map() {
        let release = std::sync::Barrier::new(129);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for _ in 0..128 {
                scope.spawn(|| checked_gate(&release, &tx));
            }
            for _ in 0..128 {
                rx.recv().unwrap();
            }
            // The newest frame must be admitted even if older LRU records have been evicted.
            assert_eq!(checked_gate(&std::sync::Barrier::new(1), &tx), 17);
            release.wait();
        });
    }

    fn bpf_resources() -> Vec<Vec<u8>> {
        ["link", "map", "prog"]
            .map(|kind| {
                let output = Command::new("bpftool")
                    .args([kind, "show"])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                output.stdout
            })
            .into()
    }

    fn child() {
        println!("ready");
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap();
            if line == "exec" {
                panic!("{}", Command::new("/proc/self/exe").arg("target").exec());
            }
            if line == "map-full" {
                exhaust_return_map();
                println!("done");
                continue;
            }
            if line == "recursion" {
                println!("{}", checked_recursive(black_box(3)));
                continue;
            }
            if line == "fork" {
                // Copy-on-write child: different PID and address space.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    black_box(checked_quantity(black_box(5)));
                    unsafe { libc::_exit(0) };
                }
                reap(pid);
                // Shared address space but a different thread group, which the
                // kernel's mm-based uprobe_multi filter alone would admit.
                let mut stack = vec![0u8; 256 * 1024];
                let top = (stack.as_mut_ptr() as usize + stack.len()) & !15;
                let pid = unsafe {
                    libc::clone(
                        shared_vm_child,
                        top as *mut libc::c_void,
                        libc::CLONE_VM | libc::SIGCHLD,
                        std::ptr::null_mut(),
                    )
                };
                assert!(pid > 0);
                reap(pid);
                drop(stack);
                black_box(checked_quantity(black_box(6)));
                println!("done");
                continue;
            }
            if let Some(n) = line.strip_prefix("many ") {
                for i in 0..n.parse::<i64>().unwrap() {
                    black_box(checked_quantity(black_box(i)));
                }
                println!("done");
                continue;
            }
            if let Some(cpu) = line.strip_prefix("change-uid ") {
                let cpu: usize = cpu.parse().unwrap();
                std::thread::spawn(move || unsafe {
                    let mut set: libc::cpu_set_t = std::mem::zeroed();
                    libc::CPU_SET(cpu, &mut set);
                    assert_eq!(libc::sched_setaffinity(0, size_of_val(&set), &set), 0);
                    assert_eq!(libc::sched_getcpu(), cpu as i32);
                    assert_eq!(libc::syscall(libc::SYS_setresuid, -1i64, 1000i64, -1i64), 0);
                    black_box(checked_quantity(7));
                    assert_eq!(libc::syscall(libc::SYS_setresuid, -1i64, 0i64, -1i64), 0);
                })
                .join()
                .unwrap();
                black_box(checked_quantity(7));
                println!("done");
                continue;
            }
            if line == "burst" {
                std::thread::scope(|scope| {
                    for t in 0..4 {
                        scope.spawn(move || {
                            for i in 0..50 {
                                black_box(checked_quantity(black_box(50 * t + i)));
                            }
                        });
                    }
                });
                println!("done");
                continue;
            }
            if line == "member-errors" {
                let mut link = 0u64;
                let root = &raw mut link;
                for pointer in [0, root as u64, u64::MAX, 1] {
                    link = pointer;
                    black_box(&link);
                    checked_string(root.cast());
                }
                println!("done");
                continue;
            }
            if let Some(text) = line.strip_prefix("cstr ") {
                let string = std::ffi::CString::new(text).unwrap();
                checked_string(if text == "null" {
                    std::ptr::null()
                } else {
                    string.as_bytes_with_nul().as_ptr()
                });
                println!("done");
                continue;
            }
            let value = line.parse::<i64>().unwrap();
            println!("{}", checked_quantity(black_box(value)));
        }
    }

    fn hex(s: &str) -> Result<u64, ParseIntError> {
        u64::from_str_radix(s, 16)
    }

    fn file_offset(pc: u64) -> u64 {
        fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .find_map(|line| {
                let mut cols = line.split_whitespace();
                let (start, end) = cols.next()?.split_once('-')?;
                let (start, end) = (hex(start).ok()?, hex(end).ok()?);
                if !(start..end).contains(&pc) || !cols.next()?.contains('x') {
                    return None;
                }
                Some(hex(cols.next()?).ok()? + pc - start)
            })
            .unwrap()
    }

    fn start_ticks(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let tail = &stat[stat.rfind(')').unwrap() + 1..];
        tail.split_whitespace().nth(19).unwrap().parse().unwrap()
    }

    fn spawn_target(
        uid: Option<u32>,
    ) -> (
        std::process::Child,
        impl Write,
        impl Iterator<Item = String>,
    ) {
        let mut command = Command::new("/proc/self/exe");
        command
            .arg("target")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(uid) = uid {
            command.uid(uid).gid(uid);
        }
        let mut target = command.spawn().unwrap();
        let stdin = target.stdin.take().unwrap();
        let mut stdout = BufReader::new(target.stdout.take().unwrap())
            .lines()
            .map(Result::unwrap);
        assert_eq!(stdout.next().unwrap(), "ready");
        (target, stdin, stdout)
    }

    pub fn run() {
        if env::args().nth(1).as_deref() == Some("target") {
            child();
            return;
        }
        let baseline = bpf_resources();
        let object = fs::read("ald-ebpf").unwrap();
        // Emit verifier diagnostics here, in the isolated fixture, before loading live sessions.
        {
            let mut verifier = aya::Ebpf::load(&object).unwrap();
            for name in ["observe", "observe_exit"] {
                let program: &mut aya::programs::UProbe =
                    verifier.program_mut(name).unwrap().try_into().unwrap();
                program.load().unwrap();
            }
        }
        let offset = file_offset(checked_quantity as *const () as u64);
        let quantity_rets =
            super::support::return_offsets("./acceptance", "checked_quantity", offset);
        let (mut target, mut stdin, mut stdout) = spawn_target(None);
        let exe = File::open(format!("/proc/{}/exe", target.id())).unwrap();
        let base = Plan {
            session_id: 1,
            pid: target.id(),
            uid: unsafe { libc::getuid() },
            start_time_ticks: start_ticks(target.id()),
            file_offset: offset,
            return_offsets: &[],
            duration_seconds: 30,
            max_events: 100,
            condition: None,
            sample_rate: 10_000,
            width: 8,
            operand: Operand::Register(5),
            mode: Mode::Scalar,
        };
        macro_rules! hit {
            ($v:expr) => {{
                let v: i64 = $v;
                writeln!(stdin, "{v}").unwrap();
                assert_eq!(stdout.next().unwrap(), (v * 17 + 3).to_string());
            }};
        }
        // The same pointer chain must report the same specific errors before and after filtering.
        for condition in [
            None,
            Some(ald_probe::Condition {
                operator: 1,
                signed: false,
                constant: 42,
            }),
        ] {
            let mut session = Session::attach(
                &object,
                &exe,
                Plan {
                    condition,
                    file_offset: file_offset(checked_string as *const () as u64),
                    mode: Mode::Member {
                        links: [0; 3],
                        count: 1,
                        offset: 0,
                        sequence: ald_probe::Sequence::Scalar,
                        data_offset: 0,
                        length_offset: 0,
                        capacity_offset: None,
                    },
                    ..base
                },
                || true,
            )
            .unwrap();
            writeln!(stdin, "member-errors").unwrap();
            assert_eq!(stdout.next().unwrap(), "done");
            session.stop().unwrap();
            for status in [
                ald_probe::NULL_POINTER,
                ald_probe::CYCLE,
                ald_probe::ADDRESS_OVERFLOW,
                READ_FAILED,
            ] {
                assert_eq!(session.next().unwrap().unwrap().status, status);
            }
            assert_eq!(session.condition_unmatched().unwrap(), 0);
        }
        // FR-210: an inaccessible address must never compare as zero.
        for failed in [false, true] {
            let operand = if failed {
                Operand::RegisterAddress {
                    register: 5,
                    displacement: 0,
                }
            } else {
                base.operand
            };
            let mut s = Session::attach(
                &object,
                &exe,
                Plan {
                    condition: Some(ald_probe::Condition {
                        operator: 2,
                        signed: true,
                        constant: 0,
                    }),
                    sample_rate: 5000,
                    operand,
                    ..base
                },
                || true,
            )
            .unwrap();
            for _ in 0..48 {
                hit!(1);
            }
            s.stop().unwrap();
            let (attempts, drops) = s.counts().unwrap();
            assert!(attempts > 0 && attempts < 48);
            assert_eq!((drops, s.condition_unmatched().unwrap()), (0, 0));
            for _ in 0..attempts {
                assert_eq!(
                    s.next().unwrap().unwrap().status,
                    if failed { READ_FAILED } else { CAPTURED }
                );
            }
            assert!(s.next().unwrap().is_none());
        }
        println!("FR-210 sampled matches and read failures passed");
        let mut single = Session::attach(
            &object,
            &exe,
            Plan {
                max_events: 1,
                ..base
            },
            || true,
        )
        .unwrap();
        hit!(42);
        hit!(43);
        single.stop().unwrap();
        assert_eq!(single.counts().unwrap(), (1, 0));
        let event = single.next().unwrap().unwrap();
        assert_eq!(i64::from_le_bytes(event.data[..8].try_into().unwrap()), 42);
        assert!(single.next().unwrap().is_none());
        drop(single);
        let mut bits = Session::attach(
            &object,
            &exe,
            Plan {
                operand: Operand::RegisterBit(5),
                width: 1,
                ..base
            },
            || true,
        )
        .unwrap();
        for i in [42, 43] {
            hit!(i);
            let event = bits.next().unwrap().unwrap();
            assert_eq!(
                (event.status, event.len, event.data[0]),
                (CAPTURED, 1, (i & 1) as u8)
            );
            assert!(event.data[1..].iter().all(|v| *v == 0));
        }
        bits.detach().unwrap();
        for (mode, reg) in [(Mode::Scalar, 5), (Mode::Return, 0)] {
            let mut s = Session::attach(
                &object,
                &exe,
                Plan {
                    mode,
                    return_offsets: if mode == Mode::Return {
                        &quantity_rets
                    } else {
                        &[]
                    },
                    operand: Operand::Register(reg),
                    ..base
                },
                || true,
            )
            .unwrap();
            for i in -50..50 {
                hit!(i);
                let event = s.next().unwrap().expect("missing synchronous record");
                assert_eq!(event.status, CAPTURED);
                let captured = i64::from_le_bytes(event.data[..8].try_into().unwrap());
                if mode == Mode::Return {
                    assert_eq!(captured, i * 17 + 3);
                    assert!(event.duration_ns > 0);
                } else {
                    assert_eq!(captured, i);
                }
            }
            hit!(90);
            assert!(s.next().unwrap().is_none());
            s.stop().unwrap();
            assert_eq!(s.counts().unwrap(), (100, 0));
        }
        println!("200 probe values matched; return timing and budget checked");
        let mut s = Session::attach(
            &object,
            &exe,
            Plan {
                duration_seconds: 1,
                ..base
            },
            || true,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        hit!(6);
        assert!(s.next().unwrap().is_none());
        assert_eq!(s.counts().unwrap(), (0, 0));
        s.detach().unwrap();
        let mut s = Session::attach(
            &object,
            &exe,
            Plan {
                file_offset: file_offset(checked_string as *const () as u64),
                mode: Mode::CString,
                ..base
            },
            || true,
        )
        .unwrap();
        for (input, status) in [
            ("ready".to_owned(), CAPTURED),
            ("X".repeat(254), CAPTURED),
            // The helper's limit NUL makes exactly 255 bytes indistinguishable from longer.
            ("X".repeat(255), TRUNCATED),
            ("X".repeat(256), TRUNCATED),
            ("null".to_owned(), READ_FAILED),
        ] {
            writeln!(stdin, "cstr {input}").unwrap();
            assert_eq!(stdout.next().unwrap(), "done");
            let event = s.next().unwrap().unwrap();
            assert_eq!(event.status, status);
            if status == CAPTURED {
                assert_eq!(&event.data[..usize::from(event.len) - 1], input.as_bytes());
                assert_eq!(event.data[usize::from(event.len) - 1], 0);
            } else {
                assert_eq!(event.len, 0);
                assert!(event.data.iter().all(|b| *b == 0), "partial target bytes");
            }
        }
        s.detach().unwrap();
        let mut s = Session::attach(&object, &exe, base, || true).unwrap();
        writeln!(stdin, "burst").unwrap();
        assert_eq!(stdout.next().unwrap(), "done");
        s.stop().unwrap();
        let (attempted, dropped) = s.counts().unwrap();
        let mut captured = 0;
        while let Some(event) = s.next().unwrap() {
            assert_eq!(event.status, CAPTURED);
            captured += 1;
        }
        assert_eq!(attempted, 100);
        assert!(dropped > 0);
        assert_eq!(captured + dropped, 100);
        drop(s);
        let recursive_offset = file_offset(checked_recursive as *const () as u64);
        let recursive_rets =
            super::support::return_offsets("./acceptance", "checked_recursive", recursive_offset);
        let mut recursive = Session::attach(
            &object,
            &exe,
            Plan {
                mode: Mode::Return,
                file_offset: recursive_offset,
                return_offsets: &recursive_rets,
                operand: Operand::Register(0),
                ..base
            },
            || true,
        )
        .unwrap();
        writeln!(stdin, "recursion").unwrap();
        assert_eq!(stdout.next().unwrap(), "7");
        let mut previous_duration = 0;
        for expected in [1, 2, 4, 7] {
            let event = recursive.next().unwrap().unwrap();
            assert_eq!(event.status, CAPTURED);
            assert_eq!(
                u64::from_le_bytes(event.data[..8].try_into().unwrap()),
                expected
            );
            assert!(event.duration_ns > previous_duration);
            previous_duration = event.duration_ns;
        }
        recursive.detach().unwrap();
        let gate_offset = file_offset(checked_gate as *const () as u64);
        let gate_rets = super::support::return_offsets("./acceptance", "checked_gate", gate_offset);
        let mut full = Session::attach(
            &object,
            &exe,
            Plan {
                mode: Mode::Return,
                file_offset: gate_offset,
                return_offsets: &gate_rets,
                operand: Operand::Register(0),
                ..base
            },
            || true,
        )
        .unwrap();
        writeln!(stdin, "map-full").unwrap();
        assert_eq!(stdout.next().unwrap(), "done");
        let newest = full.next().unwrap().unwrap();
        assert_eq!(newest.status, CAPTURED);
        assert_eq!(i64::from_le_bytes(newest.data[..8].try_into().unwrap()), 17);
        assert!(newest.duration_ns > 0);
        full.detach().unwrap();
        println!(
            "Recursive frames matched individually; a full LRU correlation map admitted the newest frame"
        );
        let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as usize;
        for cpu in 0..cpus {
            let mut changed = Session::attach(&object, &exe, base, || true).unwrap();
            writeln!(stdin, "change-uid {cpu}").unwrap();
            assert_eq!(stdout.next().unwrap(), "done");
            assert!(changed.revoked().unwrap(), "credential change on CPU {cpu}");
            assert!(changed.next().unwrap().is_none());
            changed.detach().unwrap();
        }
        println!("Cross-thread effective UID transition revoked capture on each of {cpus} CPUs");
        let mut wrap = Session::attach(
            &object,
            &exe,
            Plan {
                operand: Operand::RegisterValue {
                    register: 5,
                    displacement: -100,
                },
                ..base
            },
            || true,
        )
        .unwrap();
        for v in [42, 150] {
            hit!(v);
            let event = wrap.next().unwrap().unwrap();
            assert_eq!(event.status, CAPTURED);
            assert_eq!(
                i64::from_le_bytes(event.data[..8].try_into().unwrap()),
                v - 100
            );
        }
        wrap.detach().unwrap();
        println!("Register value arithmetic wraps modulo 2^64 like DWARF");
        let mut stale = Session::attach(
            &object,
            &exe,
            Plan {
                start_time_ticks: base.start_time_ticks + 1,
                ..base
            },
            || true,
        )
        .unwrap();
        hit!(8);
        stale.stop().unwrap();
        assert!(stale.next().unwrap().is_none());
        assert_eq!(stale.counts().unwrap(), (0, 0));
        drop(stale);
        let mut s = Session::attach(&object, &exe, base, || true).unwrap();
        writeln!(stdin, "fork").unwrap();
        assert_eq!(stdout.next().unwrap(), "done");
        s.stop().unwrap();
        let event = s.next().unwrap().unwrap();
        assert_eq!(i64::from_le_bytes(event.data[..8].try_into().unwrap()), 6);
        assert!(
            s.next().unwrap().is_none(),
            "forked or CLONE_VM child captured"
        );
        drop(s);
        println!("Other incarnation, forked child and shared-VM child were not captured");
        let mut both = [
            Session::attach(&object, &exe, base, || true).unwrap(),
            Session::attach(
                &object,
                &exe,
                Plan {
                    session_id: 2,
                    mode: Mode::Return,
                    return_offsets: &quantity_rets,
                    operand: Operand::Register(0),
                    ..base
                },
                || true,
            )
            .unwrap(),
        ];
        for v in [11, -12, 13] {
            hit!(v);
            let [entry, ret] = both.each_mut().map(|s| s.next().unwrap().unwrap());
            assert_eq!((entry.session_id, ret.session_id), (1, 2));
            assert_eq!(i64::from_le_bytes(entry.data[..8].try_into().unwrap()), v);
            assert_eq!(
                i64::from_le_bytes(ret.data[..8].try_into().unwrap()),
                v * 17 + 3
            );
        }
        for s in both {
            s.detach().unwrap();
        }
        println!("Two concurrent sessions on one target kept separate correct streams");
        // Rates are in units of 0.01%.
        let mut sampled_count = |sample_rate: u16, calls: u32| {
            let mut sampled = Session::attach(
                &object,
                &exe,
                Plan {
                    sample_rate,
                    ..base
                },
                || true,
            )
            .unwrap();
            writeln!(stdin, "many {calls}").unwrap();
            assert_eq!(stdout.next().unwrap(), "done");
            sampled.stop().unwrap();
            let (attempted, dropped) = sampled.counts().unwrap();
            let mut seen = 0;
            while let Some(event) = sampled.next().unwrap() {
                assert_eq!(event.status, CAPTURED);
                seen += 1;
            }
            assert_eq!((attempted, dropped), (seen, 0));
            seen
        };
        let seen = sampled_count(100, 3000);
        // Binomial(3000, 0.01): mean 30, standard deviation 5.4.
        assert!((10..=55).contains(&seen), "{seen} sampled hits");
        println!("1% sampling captured {seen} of 3000 calls");
        let seen = sampled_count(30, 10_000);
        // Binomial(10000, 0.003): mean 30, standard deviation 5.5. Events are read only
        // after the calls, so the count must stay within the 55-record ring (+4.5 standard
        // deviations). The bounds exclude both 1% (mean 100) and 0.03% (mean 3).
        assert!((10..=55).contains(&seen), "{seen} sampled hits");
        println!("0.3% sampling captured {seen} of 10000 calls");
        // An unrelated non-root process mapping the same ELF inode.
        fs::set_permissions(".", fs::Permissions::from_mode(0o755)).unwrap();
        let (mut other, mut other_in, mut other_out) = spawn_target(Some(1000));
        let mut other_hit = |v: i64| {
            writeln!(other_in, "{v}").unwrap();
            assert_eq!(other_out.next().unwrap(), (v * 17 + 3).to_string());
        };
        let mut s = Session::attach(&object, &exe, base, || true).unwrap();
        other_hit(21);
        hit!(22);
        s.stop().unwrap();
        assert_eq!(
            i64::from_le_bytes(s.next().unwrap().unwrap().data[..8].try_into().unwrap()),
            22
        );
        assert!(s.next().unwrap().is_none(), "unrelated process captured");
        drop(s);
        let other_exe = File::open(format!("/proc/{}/exe", other.id())).unwrap();
        let other_plan = Plan {
            pid: other.id(),
            uid: 1000,
            start_time_ticks: start_ticks(other.id()),
            ..base
        };
        for (uid, expected) in [(1000, Some(23)), (0, None)] {
            let mut s =
                Session::attach(&object, &other_exe, Plan { uid, ..other_plan }, || true).unwrap();
            other_hit(23);
            s.stop().unwrap();
            let event = s.next().unwrap();
            assert_eq!(
                event.map(|e| i64::from_le_bytes(e.data[..8].try_into().unwrap())),
                expected
            );
            assert!(s.next().unwrap().is_none());
        }
        drop(other_in);
        assert!(other.wait().unwrap().success());
        println!("Non-root target captured; same-ELF process and wrong UID were not");
        println!("C string boundaries and concurrent ring pressure verified");

        let open_fds = || fs::read_dir("/proc/self/fd").unwrap().count();
        let fds = open_fds();
        for _ in 0..100 {
            Session::attach(&object, &exe, base, || true)
                .unwrap()
                .detach()
                .unwrap();
        }
        assert_eq!(open_fds(), fds);
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while bpf_resources() != baseline {
            assert!(std::time::Instant::now() < deadline, "kernel resource leak");
        }
        println!("100 attach/detach cycles retained zero extra links, maps, programs or FDs");
        let mut s = Session::attach(&object, &exe, base, || true).unwrap();
        writeln!(stdin, "exec").unwrap();
        assert_eq!(stdout.next().unwrap(), "ready");
        writeln!(stdin, "10").unwrap();
        assert_eq!(stdout.next().unwrap(), "173");
        assert!(s.revoked().unwrap());
        assert!(s.next().unwrap().is_none());
        s.detach().unwrap();
        println!("TTL and same-inode exec stopped reads");
        drop(stdin);
        assert!(target.wait().unwrap().success());
    }
}
fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    guest::run();
}
