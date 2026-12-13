//! Run the ignored tests on the privileged x86-64 Linux acceptance runner.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use application_live_debugger::{
    artifact::Artifact,
    target::{Approval, Target},
};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

fn approval(pid: u32, elf: &Path) -> Approval {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    Approval {
        boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .into(),
        pid,
        // SAFETY: getuid has no arguments or safety preconditions.
        uid: unsafe { libc::getuid() },
        start_time_ticks: ticks.parse().unwrap(),
        gid: None,
        build_evidence: None,
        debug_file: None,
        artifact: Artifact::parse(&fs::read(elf).unwrap()).unwrap().id,
    }
}

#[test]
#[ignore = "requires the Linux privileged acceptance runner"]
fn pinned_fixture_rejects_stale_and_unapproved_targets() {
    let path =
        env::var_os("ALD_TEST_FIXTURE").unwrap_or_else(|| env!("CARGO_BIN_EXE_ald-fixture").into());
    let mut child = Command::new(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let approved = approval(child.id(), Path::new(&path));
    let mut wrong = approved.clone();
    wrong.start_time_ticks += 1;
    assert_eq!(Target::register(wrong).err(), Some("target_exited"));
    let mut wrong = approved.clone();
    wrong.uid = wrong.uid.wrapping_add(1);
    assert_eq!(Target::register(wrong).err(), Some("unauthorized"));
    let mut wrong = approved.clone();
    wrong.boot_id.clear();
    assert_eq!(Target::register(wrong).err(), Some("unauthorized"));
    for build_id in [true, false] {
        let mut wrong = approved.clone();
        if build_id {
            wrong.artifact.build_id.clear();
        } else {
            wrong.artifact.sha256.clear();
        }
        assert_eq!(Target::register(wrong).err(), Some("build_mismatch"));
    }
    let target = Target::register(approved).unwrap();
    assert!(target.revalidate().is_ok());
    assert_eq!(
        fs::read(target.executable_path()).unwrap(),
        target.artifact_bytes()
    );
    writeln!(child.stdin.take().unwrap(), "51").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"51,1,20\n");
    assert_eq!(target.revalidate(), Err("target_exited"));
}

fn child_command() -> Command {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", "exec_child", "--nocapture", "--test-threads=1"]);
    cmd.env("ALD_TEST_EXEC_CHILD", "1");
    cmd
}

#[test]
fn exec_child() {
    if env::var_os("ALD_TEST_EXEC_CHILD").is_none() {
        return;
    }
    println!("IMAGE_READY");
    std::io::stdout().flush().unwrap();
    if std::io::stdin()
        .lock()
        .lines()
        .next()
        .transpose()
        .unwrap()
        .is_some()
    {
        panic!("exec failed: {}", child_command().exec());
    }
}

#[test]
#[ignore = "requires the Linux privileged acceptance runner"]
fn same_inode_exec_revokes_existing_registration() {
    let mut child = child_command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ready = || {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(output.read_line(&mut line).unwrap() > 0);
            if line.trim_end().ends_with("IMAGE_READY") {
                break;
            }
        }
    };
    ready();
    let approved = approval(child.id(), &env::current_exe().unwrap());
    let target = Target::register(approved).unwrap();
    target.revalidate().unwrap();
    writeln!(child.stdin.as_mut().unwrap(), "exec").unwrap();
    ready();
    assert_eq!(target.revalidate(), Err("target_exited"));
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "requires an isolated root Linux guest"]
fn elevated_or_unapproved_gid_is_rejected() {
    let mut approved = approval(std::process::id(), &env::current_exe().unwrap());
    // SAFETY: getgid has no arguments or safety preconditions.
    let gid = unsafe { libc::getgid() };
    approved.gid = Some(gid.wrapping_add(1));
    assert_eq!(
        Target::register(approved.clone()).err(),
        Some("unauthorized")
    );
    approved.gid = Some(gid);
    let target = Target::register(approved).unwrap();
    std::thread::scope(|scope| {
        let (ready, changed) = std::sync::mpsc::channel();
        let (release, done) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            // Raise only this thread's effective GID, as a set-group-ID exec would.
            // SAFETY: integer credentials for one disposable thread in the root guest.
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_setresgid, -1i32, 65534i32, -1i32) },
                0
            );
            ready.send(()).unwrap();
            let _ = done.recv();
        });
        changed.recv().unwrap();
        let validation = target.revalidate_for_attach();
        drop(release);
        assert_eq!(validation, Err("unauthorized"));
    });
}

#[test]
#[ignore = "requires an isolated root Linux guest"]
fn preexisting_sibling_with_different_credentials_is_rejected() {
    let approved = approval(std::process::id(), &env::current_exe().unwrap());
    let target = Target::register(approved).unwrap();
    std::thread::scope(|scope| {
        let (ready, changed) = std::sync::mpsc::channel();
        let (release, done) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            // Use the Linux syscall directly to change only this disposable thread.
            // SAFETY: integer credentials, preserving real/saved UID in the guest.
            assert_eq!(
                unsafe { libc::syscall(libc::SYS_setresuid, -1i32, 65534i32, -1i32) },
                0
            );
            ready.send(()).unwrap();
            let _ = done.recv();
        });
        changed.recv().unwrap();
        let validation = target.revalidate_for_attach();
        drop(release);
        assert_eq!(validation, Err("unauthorized"));
    });
}
