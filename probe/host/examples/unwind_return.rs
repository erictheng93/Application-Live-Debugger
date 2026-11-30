//! Live evidence for the `unsupported_unwind` gate: a panic=unwind Rust unwind that crosses a
//! frame whose return address a uretprobe replaced aborts the target. Drives the probe layer
//! directly (no product gate) against panic=unwind builds of probe/unwind_target.rs.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use ald_probe::{CAPTURED, Mode, Operand, Plan, Session};
    use std::{
        env,
        fs::{self, File},
        io::{BufRead, BufReader, Write},
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };

    const OUTER: usize = 0;
    const MIDDLE: usize = 1;
    const INNER: usize = 2;
    /// _URC_END_OF_STACK: the unwinder found no FDE for the uretprobe trampoline address.
    const ABORT: &str = "fatal runtime error: failed to initiate panic, error 5";

    fn start_ticks(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let tail = &stat[stat.rfind(')').unwrap() + 1..];
        tail.split_whitespace().nth(19).unwrap().parse().unwrap()
    }

    /// One fresh target per run, since a case may kill it. Returns the output line per call,
    /// the values captured per call, the wait status and stderr.
    #[allow(clippy::type_complexity)]
    fn run_case(
        object: &[u8],
        target: &str,
        probe: usize,
        mode: Mode,
        trigger: u64,
    ) -> (
        Vec<Option<String>>,
        Vec<Vec<u64>>,
        std::process::ExitStatus,
        String,
    ) {
        let err_path = "unwind-stderr";
        let mut child = Command::new(target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(err_path).unwrap())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in stdout.lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let next = || rx.recv_timeout(Duration::from_secs(30)).ok();
        let ready = next().unwrap();
        let offsets: Vec<u64> = ready
            .split(' ')
            .skip(1)
            .map(|v| v.parse().unwrap())
            .collect();
        let exe = File::open(format!("/proc/{}/exe", child.id())).unwrap();
        let mut session = Session::attach(
            object,
            &exe,
            Plan {
                session_id: 1,
                pid: child.id(),
                uid: unsafe { libc::getuid() },
                start_time_ticks: start_ticks(child.id()),
                file_offset: offsets[probe],
                duration_seconds: 30,
                max_events: 100,
                sample_rate: 10_000,
                width: 8,
                operand: Operand::Register(if mode == Mode::Return { 0 } else { 5 }),
                mode,
            },
            || true,
        )
        .unwrap();
        let drain = |s: &mut Session| {
            let mut got = Vec::new();
            while let Some(e) = s.next().unwrap() {
                assert_eq!(e.status, CAPTURED);
                assert!(mode != Mode::Return || e.duration_ns > 0);
                got.push(u64::from_le_bytes(e.data[..8].try_into().unwrap()));
            }
            got
        };
        let (mut lines, mut events) = (Vec::new(), Vec::new());
        for n in [5, trigger, 6, 7, trigger, 8] {
            let line = writeln!(stdin, "{n}").ok().and_then(|_| next());
            events.push(drain(&mut session));
            let dead = line.is_none();
            lines.push(line);
            if dead {
                break;
            }
        }
        drop(stdin);
        let status = child.wait().unwrap();
        session.stop().unwrap();
        assert!(drain(&mut session).is_empty());
        session.detach().unwrap();
        (lines, events, status, fs::read_to_string(err_path).unwrap())
    }

    pub fn run() {
        let object = fs::read("ald-ebpf").unwrap();
        let caught = || Some("caught".to_owned());
        let line = |v: u64| Some(v.to_string());
        for target in env::args().skip(1) {
            // trigger 1 panics in inner, 2 in middle; outer holds the catch_unwind.
            for (probe, mode, trigger) in [
                (MIDDLE, Mode::Return, 1),
                (MIDDLE, Mode::Return, 2),
                (INNER, Mode::Return, 1),
                (OUTER, Mode::Return, 1),
                (OUTER, Mode::Return, 2),
                (MIDDLE, Mode::Scalar, 1),
                (MIDDLE, Mode::Scalar, 2),
            ] {
                for run in 0..3 {
                    let (lines, events, status, stderr) =
                        run_case(&object, &target, probe, mode, trigger);
                    println!(
                        "UNWIND_CASE target={target} probe={} mode={} trigger={trigger} run={run} \
                         exit_code={:?} signal={:?} lines={lines:?} events={events:?} stderr={stderr:?}",
                        ["outer", "middle", "inner"][probe],
                        if mode == Mode::Return {
                            "return"
                        } else {
                            "entry"
                        },
                        status.code(),
                        status.signal()
                    );
                    if mode == Mode::Return && probe != OUTER {
                        // The unwind crosses the hijacked frame: the target aborts.
                        let normal = if probe == INNER { 15 } else { 16 };
                        assert_eq!(lines, [line(16), None]);
                        assert_eq!(events, [vec![normal], vec![]]);
                        assert_eq!(status.signal(), Some(libc::SIGABRT));
                        assert!(stderr.contains(ABORT), "{stderr}");
                    } else {
                        // The catch is inside the hijacked frame, or no return address is replaced.
                        assert_eq!(
                            lines,
                            [line(16), caught(), line(19), line(22), caught(), line(25)]
                        );
                        let expected: Vec<Vec<u64>> = if mode == Mode::Return {
                            [16, u64::MAX, 19, 22, u64::MAX, 25].map(|v| vec![v]).into()
                        } else {
                            [5, trigger, 6, 7, trigger, 8].map(|v| vec![v]).into()
                        };
                        assert_eq!(events, expected);
                        assert!(status.success() && !stderr.contains("fatal runtime error"));
                    }
                }
            }
        }
        println!(
            "UNWIND_ABORT unwind across a uretprobe-hijacked frame aborted the panic=unwind target"
        );
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    guest::run();
}
