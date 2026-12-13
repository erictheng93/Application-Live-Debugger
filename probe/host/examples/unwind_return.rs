//! Validate normal RET-site events and caught Rust unwinds in an isolated guest.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod support;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod guest {
    use ald_probe::{CAPTURED, Mode, Operand, Plan, Session};
    use std::{
        env,
        fs::{self, File},
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };

    fn start_ticks(pid: u32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let tail = &stat[stat.rfind(')').unwrap() + 1..];
        tail.split_whitespace().nth(19).unwrap().parse().unwrap()
    }

    fn run_case(object: &[u8], target: &str, probe: usize) {
        let symbol = ["outer", "middle", "inner"][probe];
        let mut child = Command::new(target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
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
        let next = || {
            rx.recv_timeout(Duration::from_secs(30))
                .expect("fixture response")
        };
        let ready = next();
        let offsets: Vec<u64> = ready
            .split(' ')
            .skip(1)
            .map(|v| v.parse().unwrap())
            .collect();
        let exe = File::open(format!("/proc/{}/exe", child.id())).unwrap();
        let returns = super::support::return_offsets(target, symbol, offsets[probe]);
        let mut session = Session::attach(
            object,
            &exe,
            Plan {
                session_id: 1,
                pid: child.id(),
                uid: unsafe { libc::getuid() },
                start_time_ticks: start_ticks(child.id()),
                file_offset: offsets[probe],
                return_offsets: &returns,
                duration_seconds: 30,
                max_events: 100,
                condition: None,
                sample_rate: 10_000,
                width: 8,
                operand: Operand::Register(0),
                mode: Mode::Return,
            },
            || true,
        )
        .unwrap();
        let mut call = |command: &str, response: &str, expected: Option<u64>, min_ns| {
            writeln!(stdin, "{command}").unwrap();
            assert_eq!(next(), response);
            let mut values = Vec::new();
            while let Some(event) = session.next().unwrap() {
                assert_eq!(event.status, CAPTURED);
                assert!(event.duration_ns >= min_ns);
                values.push(u64::from_le_bytes(event.data[..8].try_into().unwrap()));
            }
            assert_eq!(
                values,
                expected.into_iter().collect::<Vec<_>>(),
                "{symbol} {command}"
            );
        };
        call("5", "16", Some(if probe == 2 { 15 } else { 16 }), 1);
        for command in ["1", "2"] {
            call(command, "caught", (probe == 0).then_some(u64::MAX), 1);
        }
        if probe == 1 {
            call("storm", "caught 10000", None, 1);
            call("recover", "25", Some(25), 2_000_000);
            println!("UNWIND_STORM target={target} panics=10000 recovered=25");
        }
        call("8", "25", Some(if probe == 2 { 24 } else { 25 }), 2_000_000);
        drop(stdin);
        assert!(child.wait().unwrap().success());
        session.stop().unwrap();
        let expected_count = [4, 3, 2][probe];
        assert_eq!(session.counts().unwrap(), (expected_count, 0));
        assert!(session.next().unwrap().is_none());
        session.detach().unwrap();
        println!("UNWIND_RET_SITES target={target} symbol={symbol} survived=true");
    }

    pub fn run() {
        let object = fs::read("ald-ebpf").unwrap();
        for target in env::args().skip(1) {
            for probe in 0..3 {
                run_case(&object, &target, probe);
            }
        }
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    guest::run();
}
