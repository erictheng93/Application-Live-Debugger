//! Isolated kernel acceptance check. Only attaches to this program's spawned child.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use ald_probe::{CAPTURED, Mode, Operand, Plan, READ_FAILED, Session, TRUNCATED};
    use std::{
        env,
        fs::{self, File},
        hint::black_box,
        io::{BufRead, BufReader, Write},
        num::ParseIntError,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::Duration,
    };

    #[inline(never)]
    extern "C" fn checked_quantity(quantity: i64) -> i64 {
        black_box(quantity) * 17 + 3
    }

    #[inline(never)]
    extern "C" fn checked_string(text: *const u8) {
        black_box(text);
    }

    #[inline(never)]
    extern "C" fn checked_recursive(depth: u32) -> u64 {
        if depth == 0 {
            return 1;
        }
        black_box(checked_recursive(black_box(depth - 1))) + u64::from(depth)
    }

    #[inline(never)]
    fn checked_gate(release: &std::sync::Barrier, entered: &std::sync::mpsc::Sender<()>) -> i64 {
        entered.send(()).unwrap();
        release.wait();
        black_box(17)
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
            // This frame cannot enter the full map and must return first.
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
            if line == "change-uid" {
                std::thread::spawn(|| unsafe {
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
            for name in ["observe", "observe_return"] {
                let program: &mut aya::programs::UProbe =
                    verifier.program_mut(name).unwrap().try_into().unwrap();
                program.load().unwrap();
            }
        }
        let offset = file_offset(checked_quantity as *const () as u64);
        let mut target = Command::new("/proc/self/exe")
            .arg("target")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = target.stdin.take().unwrap();
        let mut stdout = BufReader::new(target.stdout.take().unwrap()).lines();
        assert_eq!(stdout.next().unwrap().unwrap(), "ready");
        let exe = File::open(format!("/proc/{}/exe", target.id())).unwrap();
        let base = Plan {
            session_id: 1,
            pid: target.id(),
            uid: unsafe { libc::getuid() },
            file_offset: offset,
            duration_seconds: 30,
            max_events: 100,
            sample_percent: 100,
            width: 8,
            operand: Operand::Register(5),
            mode: Mode::Scalar,
        };
        let mut hit = |v: i64| {
            writeln!(stdin, "{v}").unwrap();
            assert_eq!(stdout.next().unwrap().unwrap(), (v * 17 + 3).to_string());
        };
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
        hit(42);
        hit(43);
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
            hit(i);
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
                    operand: Operand::Register(reg),
                    ..base
                },
                || true,
            )
            .unwrap();
            for i in -50..50 {
                hit(i);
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
            hit(90);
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
        hit(6);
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
            ("X".repeat(255), CAPTURED),
            ("X".repeat(256), TRUNCATED),
            ("null".to_owned(), READ_FAILED),
        ] {
            writeln!(stdin, "cstr {input}").unwrap();
            assert_eq!(stdout.next().unwrap().unwrap(), "done");
            let event = s.next().unwrap().unwrap();
            assert_eq!(event.status, status);
            if status == CAPTURED {
                assert_eq!(&event.data[..usize::from(event.len) - 1], input.as_bytes());
                assert_eq!(event.data[usize::from(event.len) - 1], 0);
            } else {
                assert_eq!(event.len, 0);
            }
        }
        s.detach().unwrap();
        let mut s = Session::attach(&object, &exe, base, || true).unwrap();
        writeln!(stdin, "burst").unwrap();
        assert_eq!(stdout.next().unwrap().unwrap(), "done");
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
        let mut recursive = Session::attach(
            &object,
            &exe,
            Plan {
                mode: Mode::Return,
                file_offset: file_offset(checked_recursive as *const () as u64),
                operand: Operand::Register(0),
                ..base
            },
            || true,
        )
        .unwrap();
        writeln!(stdin, "recursion").unwrap();
        assert_eq!(stdout.next().unwrap().unwrap(), "7");
        for _ in 0..3 {
            assert_eq!(
                recursive.next().unwrap().unwrap().status,
                ald_probe::UNMATCHED
            );
        }
        let outer = recursive.next().unwrap().unwrap();
        assert_eq!(outer.status, CAPTURED);
        assert_eq!(u64::from_le_bytes(outer.data[..8].try_into().unwrap()), 7);
        recursive.detach().unwrap();
        let mut full = Session::attach(
            &object,
            &exe,
            Plan {
                mode: Mode::Return,
                file_offset: file_offset(checked_gate as *const () as u64),
                operand: Operand::Register(0),
                ..base
            },
            || true,
        )
        .unwrap();
        writeln!(stdin, "map-full").unwrap();
        assert_eq!(stdout.next().unwrap().unwrap(), "done");
        assert_eq!(full.next().unwrap().unwrap().status, ald_probe::UNMATCHED);
        full.detach().unwrap();
        println!("Recursive inner returns and full correlation map explicitly marked unmatched");
        let mut changed = Session::attach(&object, &exe, base, || true).unwrap();
        writeln!(stdin, "change-uid").unwrap();
        assert_eq!(stdout.next().unwrap().unwrap(), "done");
        assert!(changed.revoked().unwrap());
        assert!(changed.next().unwrap().is_none());
        changed.detach().unwrap();
        println!("Cross-thread effective UID transition permanently revoked capture");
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
        assert_eq!(stdout.next().unwrap().unwrap(), "ready");
        writeln!(stdin, "10").unwrap();
        assert_eq!(stdout.next().unwrap().unwrap(), "173");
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
