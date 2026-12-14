//! One-shot Linux worker for processing host-approved, potentially malformed DWARF.
#![cfg(target_os = "linux")]

use crate::{
    artifact::{Artifact, ArtifactId, BuildEvidence, MAX_ELF_BYTES},
    request::{Field, Location},
    resolver::{Operand, Resolution, ValueType},
    target::Target,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{fd::FromRawFd, unix::process::CommandExt},
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, &'static str>;
const WALL_LIMIT: Duration = Duration::from_secs(6);
const REPLY_LIMIT: usize = 2048;
pub const WORKER_ARG: &str = "--resolve-worker";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    field: Option<Field>,
    #[serde(default)]
    debug: Option<(usize, String)>,
    public_string: bool,
    artifact: ArtifactId,
    #[serde(default)]
    build_evidence: Option<BuildEvidence>,
}

pub fn resolve(
    target: &Target,
    field: &Field,
    public_string: bool,
    builtin: bool,
) -> Result<Resolution> {
    // Enforce the trusted approval before invoking the untrusted-input worker.
    let returns = matches!(field.location, Location::FunctionReturn {});
    let (canonical, approved_pc) = BuildEvidence::site(
        target.approval().build_evidence.as_ref(),
        &target.approval().artifact,
        &field.function,
    )?;
    let evidence_size = target
        .approval()
        .build_evidence
        .as_ref()
        .and_then(|e| e.function_sizes.get(canonical))
        .copied();
    let approved_size = target.approval().debug_file.as_ref().and(evidence_size);
    let query = Query {
        field: Some(field.clone()),
        debug: None,
        public_string,
        artifact: target.approval().artifact.clone(),
        build_evidence: Some(BuildEvidence {
            sha256: target.approval().artifact.sha256.clone(),
            distinct_functions: [(canonical.to_owned(), approved_pc)].into(),
            function_sizes: approved_size
                .map(|n| (canonical.to_owned(), n))
                .into_iter()
                .collect(),
        }),
    };
    let parsed = invoke(target, query)?.ok_or("invalid_response")?;
    // Entry parameters can become readable only at prologue_end. The resolver
    // checks the DWARF body start against approved_pc before choosing that site.
    if returns && parsed.pc != approved_pc {
        return Err("invalid_pc");
    }
    target.revalidate()?;
    let artifact = Artifact::target(
        target.artifact_bytes(),
        &target.approval().artifact,
        target.approval().debug_file.is_some(),
    )?;
    if target.approval().debug_file.is_some() {
        artifact.check_code(parsed.pc, parsed.pc.checked_add(1).ok_or("invalid_pc")?)?;
        if let Some(n) = approved_size {
            let end = approved_pc.checked_add(n).ok_or("invalid_pc")?;
            artifact.check_code(approved_pc, end)?;
            if !(approved_pc..end).contains(&parsed.pc) {
                return Err("invalid_pc");
            }
        }
    }
    if !returns {
        // A worker may select a post-prologue instruction, but it cannot
        // establish the bounds of the approved function.
        let size = artifact.symbol_size(approved_pc)?.or(evidence_size);
        validate_site(&parsed, approved_pc, size)?;
    }
    if builtin {
        use object::{Object, ObjectSection};
        let descriptor = artifact
            .file
            .section_by_name(".ald.adapter")
            .and_then(|section| section.data().ok());
        if descriptor != Some(include_bytes!("../trace/src/marker-schema.txt").as_slice()) {
            return Err("version_mismatch");
        }
    }
    if artifact.instruction_offset(parsed.pc)? != parsed.file_offset || parsed.file_offset == 0 {
        return Err("invalid_pc");
    }
    validate(&parsed, field, public_string)?;
    if returns
        && parsed.return_offsets != artifact.return_offsets(approved_pc, None, approved_size)?
    {
        return Err("invalid_pc");
    }
    Ok(parsed)
}

fn validate_site(reply: &Resolution, entry: u64, size: Option<u64>) -> Result<()> {
    let size = size.ok_or("ambiguous_symbol")?;
    let end = entry.checked_add(size).ok_or("invalid_pc")?;
    if !(entry..end).contains(&reply.pc) {
        return Err("invalid_pc");
    }
    Ok(())
}

pub(crate) fn validate_pair(target: &Target) -> Result<()> {
    let query = Query {
        field: None,
        public_string: false,
        artifact: target.approval().artifact.clone(),
        build_evidence: None,
        debug: None,
    };
    if invoke(target, query)?.is_some() {
        return Err("invalid_response");
    }
    Ok(())
}

fn invoke(target: &Target, mut query: Query) -> Result<Option<Resolution>> {
    query.debug = target
        .approval()
        .debug_digest()
        .map(|digest| (target.artifact_bytes().len(), digest.to_owned()));
    let argument = serde_json::to_string(&query).map_err(|_| "invalid_request")?;
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(WORKER_ARG)
        .arg(argument)
        .env_clear()
        .env("ALD_PARSER_PARENT_PID", std::process::id().to_string())
        .current_dir("/")
        .stdin(target.parser_input()?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: close_range and errno inspection are async-signal-safe. Preserve the
    // command's exec-error pipe until exec; mark every non-stdio FD close-on-exec.
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| "resolver_unavailable")?;
    finish_worker(&mut child, WALL_LIMIT)
}

fn finish_worker(child: &mut Child, timeout: Duration) -> Result<Option<Resolution>> {
    let result = read_reply(child, timeout);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn read_reply(child: &mut Child, timeout: Duration) -> Result<Option<Resolution>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "resolver_unavailable")? {
            if !status.success() {
                return Err("resolver_limit");
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err("resolver_limit");
        }
        thread::sleep(Duration::from_millis(5));
    }
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or("resolver_unavailable")?
        .take(REPLY_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "resolver_unavailable")?;
    if bytes.len() > REPLY_LIMIT {
        return Err("invalid_response");
    }
    let result: std::result::Result<Option<Resolution>, String> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_response")?;
    // Error strings from the child must never be copied into an external response.
    result.map_err(|s| match s.as_str() {
        "ambiguous_symbol" => "ambiguous_symbol",
        "unsupported_return_flow" => "unsupported_return_flow",
        "unsupported_tail_call" => "unsupported_tail_call",
        "ambiguous_location" => "ambiguous_location",
        "optimized_out" => "optimized_out",
        "unsupported_location" => "unsupported_location",
        "unsupported_type" => "unsupported_type",
        "pointer_cycle" => "pointer_cycle",
        "path_too_deep" => "path_too_deep",
        "unavailable" => "unavailable",
        "invalid_pc" => "invalid_pc",
        "unsupported_debug_format" => "unsupported_debug_format",
        "no_debug_info" => "no_debug_info",
        "malformed_dwarf" => "malformed_dwarf",
        "build_mismatch" => "build_mismatch",
        "resolver_limit" => "resolver_limit",
        "malformed_elf" => "malformed_elf",
        "resolver_unavailable" => "resolver_unavailable",
        _ => "invalid_response",
    })
}

fn validate(result: &Resolution, field: &Field, public_string: bool) -> Result<()> {
    let returns = matches!(field.location, Location::FunctionReturn {});
    let has_exits = !result.return_offsets.is_empty();
    if returns != has_exits || result.return_offsets.len() > crate::resolver::MAX_RETURN_SITES {
        return Err("invalid_pc");
    }
    let w = result.byte_width;
    if !matches!(w, 1 | 2 | 4 | 8) {
        return Err("unsupported_type");
    }
    let type_ok = match result.value_type {
        ValueType::Signed => {
            result.type_name == format!("i{}", w * 8) || w == 8 && result.type_name == "isize"
        }
        ValueType::Unsigned => {
            result.type_name == format!("u{}", w * 8) || w == 8 && result.type_name == "usize"
        }
        ValueType::Bool => w == 1 && result.type_name == "bool",
        ValueType::RustString => w == 1 && matches!(result.type_name.as_str(), "&str" | "String"),
        ValueType::SignedVec | ValueType::UnsignedVec => {
            let prefix = if result.value_type == ValueType::SignedVec {
                'i'
            } else {
                'u'
            };
            w >= 2
                && (result.type_name == format!("Vec<{prefix}{}>", w * 8)
                    || w == 8 && result.type_name == format!("Vec<{prefix}size>"))
        }
        ValueType::CString => {
            w == 8
                && result.type_name == "c_string"
                && public_string
                && matches!(
                    result.operand,
                    Operand::Register(_) | Operand::RegisterAddress { .. }
                )
        }
    };
    let sequence = matches!(
        result.value_type,
        ValueType::RustString | ValueType::SignedVec | ValueType::UnsignedVec
    );
    if let Some(plan) = &result.members {
        if returns
            || result.value_type == ValueType::CString
            || plan.links.len() > 3
            || plan.capacity_offset.is_some() != (sequence && result.type_name != "&str")
            || plan.capacity_offset.is_some_and(|c| {
                c.abs_diff(plan.length_offset) < 8 || c.abs_diff(plan.data_offset) < 8
            })
            || !matches!(
                result.operand,
                Operand::Register(_)
                    | Operand::RegisterValue { .. }
                    | Operand::RegisterAddress { .. }
            )
            || if sequence {
                plan.data_offset.abs_diff(plan.length_offset) < 8
            } else {
                plan.data_offset != 0 || plan.length_offset != 0
            }
        {
            return Err("unsupported_location");
        }
    } else if sequence || field.variable.contains('.') {
        return Err("unsupported_location");
    }
    if !type_ok {
        return Err("unsupported_type");
    }
    if matches!(field.location, Location::FunctionReturn {})
        && (field.variable != "$return" || result.operand != Operand::Register(0))
    {
        return Err("unsupported_location");
    }
    let valid = match result.operand {
        Operand::Register(r) => r < 16,
        Operand::RegisterBit(r) => r < 16 && result.value_type == ValueType::Bool && w == 1,
        Operand::RegisterAddress {
            register,
            displacement,
        }
        | Operand::RegisterValue {
            register,
            displacement,
        } => register < 16 && displacement.unsigned_abs() <= 65536,
        Operand::Constant(_) => true,
    };
    if valid {
        Ok(())
    } else {
        Err("unsupported_location")
    }
}

/// Called before initializing Tokio. The privileged parent passes an approved ELF and optional sealed debug snapshot
/// on stdin, the bounded query argument and a pipe for the worker's response.
pub fn worker() -> ExitCode {
    match run_worker().and_then(|result| {
        let bytes = serde_json::to_vec(&result).map_err(|_| "invalid_response")?;
        if bytes.len() > REPLY_LIMIT {
            return Err("invalid_response");
        }
        io::stdout()
            .lock()
            .write_all(&bytes)
            .map_err(|_| "invalid_response")
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn run_worker() -> Result<Result<Option<Resolution>>> {
    // SAFETY: stdin belongs exclusively to this single-threaded worker.
    let input = unsafe { File::from_raw_fd(0) };
    let size = input.metadata().map_err(|_| "malformed_elf")?.len();
    if size > 2 * MAX_ELF_BYTES as u64 {
        return Err("resolver_limit");
    }
    let mut args = std::env::args_os().skip(2);
    let arg = args
        .next()
        .filter(|s| s.len() <= 4096 && args.next().is_none())
        .ok_or("invalid_request")?;
    if confine(true).is_err() {
        return Ok(Err("resolver_unavailable"));
    }
    let query: Query =
        serde_json::from_slice(arg.as_encoded_bytes()).map_err(|_| "invalid_request")?;
    Ok((|| {
        let size = size as usize;
        let split = query.debug.as_ref().map_or(size, |(n, _)| *n);
        if split > size || split > MAX_ELF_BYTES || size - split > MAX_ELF_BYTES {
            return Err("resolver_limit");
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| "resolver_limit")?;
        bytes.resize(size, 0);
        (&input)
            .read_exact(&mut bytes)
            .map_err(|_| "malformed_elf")?;
        let (elf, debug) = bytes.split_at(split);
        let mut image = Artifact::target(elf, &query.artifact, query.debug.is_some())?;
        if let Some((_, digest)) = query.debug {
            image.pair(debug, &digest)?;
        }
        let Some(field) = query.field else {
            return Ok(None);
        };
        image
            .resolve(
                &field.function,
                &field.variable,
                &field.location,
                query.public_string,
                query.build_evidence.as_ref(),
            )
            .map(Some)
    })())
}

/// Apply the parser's privilege, syscall and resource limits after opening an
/// operator-selected file. Preserve stdout redirection to normal files.
pub fn confine_offline() -> Result<()> {
    confine(false)
}

fn confine(worker: bool) -> Result<()> {
    // For production the parent supplies its PID explicitly, closing the race in
    // which it dies even before this executable starts.
    let parent = std::env::var("ALD_PARSER_PARENT_PID")
        .ok()
        .map(|s| s.parse::<libc::pid_t>().map_err(|_| "resolver_unavailable"))
        .transpose()?;
    // SAFETY: all FDs >=3 are inherited and disposable. Only the worker is affected
    // by identity, resource and privilege changes; no worker threads exist yet.
    unsafe {
        let parent = parent.unwrap_or_else(|| libc::getppid());
        if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) != 0 {
            return Err("resolver_unavailable");
        }
        if libc::geteuid() == 0
            && (libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(65534, 65534, 65534) != 0
                || libc::setresuid(65534, 65534, 65534) != 0)
        {
            return Err("resolver_unavailable");
        }
        // capset(2) V3 uses two u32 header fields and two triples of capability
        // words. Clear permitted, inheritable and effective sets for this task.
        let header = [0x20080522u32, 0];
        let capabilities = [0u32; 6];
        if libc::syscall(libc::SYS_capset, header.as_ptr(), capabilities.as_ptr()) != 0
            || worker
                && (libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::getppid() != parent)
        {
            return Err("resolver_unavailable");
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
        {
            return Err("resolver_unavailable");
        }
        for (resource, value) in [
            (libc::RLIMIT_CPU, 4),
            (libc::RLIMIT_AS, 512 * 1024 * 1024),
            (libc::RLIMIT_CORE, 0),
            (libc::RLIMIT_FSIZE, 0),
            (libc::RLIMIT_NOFILE, 3),
        ] {
            if resource == libc::RLIMIT_FSIZE && !worker {
                continue;
            }
            let lim = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            if libc::setrlimit(resource, &lim) != 0 {
                return Err("resolver_unavailable");
            }
        }
    }
    restrict_syscalls()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn restrict_syscalls() -> Result<()> {
    Err("resolver_unavailable")
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn restrict_syscalls() -> Result<()> {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let insn = |code: u32, jt, jf, k| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    // seccomp_data stores syscall number at byte 0 and AUDIT_ARCH at byte 4.
    // Comparing full syscall numbers also rejects the x32 ABI.
    #[cfg(target_arch = "x86_64")]
    let audit_arch = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    let audit_arch = 0xc00000b7;
    let mut filter = vec![
        insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
        insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch),
        insn(BPF_RET | BPF_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
    ];
    for call in [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        filter.push(insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, call as u32));
        filter.push(insn(BPF_RET | BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    filter.push(insn(BPF_RET | BPF_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the kernel copies this complete filter during the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0u32,
            &program,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err("resolver_unavailable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_site_requires_a_bounded_function() {
        let mut reply = Resolution {
            members: None,
            value_type: ValueType::Signed,
            pc: 100,
            file_offset: 100,
            return_offsets: Vec::new(),
            type_name: "i64".into(),
            byte_width: 8,
            operand: Operand::Register(0),
        };
        assert_eq!(validate_site(&reply, 100, Some(8)), Ok(()));
        reply.pc = 107;
        assert_eq!(validate_site(&reply, 100, Some(8)), Ok(()));
        assert_eq!(validate_site(&reply, 100, None), Err("ambiguous_symbol"));
        assert_eq!(
            validate_site(&reply, 100, Some(u64::MAX)),
            Err("invalid_pc")
        );
        for pc in [99, 108] {
            reply.pc = pc;
            assert_eq!(validate_site(&reply, 100, Some(8)), Err("invalid_pc"));
        }
    }

    #[test]
    fn stalled_worker_is_killed_and_reaped() {
        let mut child = Command::new("sleep")
            .arg("10")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        assert_eq!(
            finish_worker(&mut child, Duration::from_millis(10)).err(),
            Some("resolver_limit")
        );
        assert!(
            child
                .try_wait()
                .unwrap()
                .is_some_and(|status| !status.success())
        );
    }

    #[test]
    fn generated_scalar_plans_respect_operand_bounds() {
        use std::hash::{DefaultHasher, Hash, Hasher};
        use std::time::{SystemTime, UNIX_EPOCH};

        let seed = std::env::var("ALD_VALIDATOR_SEED")
            .map(|s| s.parse::<u64>().expect("invalid validator seed"))
            .unwrap_or_else(|_| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64
            });
        println!("validator generator seed {seed}");
        let field = Field {
            application_id: "fixture".into(),
            function: "generated".into(),
            variable: "value".into(),
            location: Location::FunctionEntry {},
        };
        for case in 0..4096 {
            let mut hash = DefaultHasher::new();
            (seed, case).hash(&mut hash);
            let bits = hash.finish();
            let width = [1, 2, 4, 8][bits as usize % 4];
            let register = ((bits >> 8) % 24) as u16;
            let displacement = ((bits >> 16) % 160_001) as i64 - 80_000;
            let signed = bits & 4 != 0;
            let result = Resolution {
                members: None,
                value_type: if signed {
                    ValueType::Signed
                } else {
                    ValueType::Unsigned
                },
                pc: 1,
                file_offset: 1,
                return_offsets: Vec::new(),
                type_name: format!("{}{}", if signed { 'i' } else { 'u' }, width * 8),
                byte_width: width,
                operand: Operand::RegisterAddress {
                    register,
                    displacement,
                },
            };
            let allowed = (0..16).contains(&register) && (-65536..=65536).contains(&displacement);
            assert_eq!(
                validate(&result, &field, false).is_ok(),
                allowed,
                "seed {seed} case {case}"
            );
        }
    }

    #[test]
    fn untrusted_response_fields_cannot_escape_type_or_field_policy() {
        let field = Field {
            application_id: "fixture".into(),
            function: "f".into(),
            variable: "n".into(),
            location: Location::FunctionEntry {},
        };
        let mut result = Resolution {
            members: None,
            value_type: ValueType::Signed,
            pc: 1,
            file_offset: 1,
            return_offsets: Vec::new(),
            type_name: "i64".into(),
            byte_width: 8,
            operand: Operand::Register(0),
        };
        validate(&result, &field, false).unwrap();
        // Feed a well-formed but out-of-function reply through the worker pipe.
        let mut forged = result.clone();
        forged.pc = 42;
        forged.file_offset = 42;
        let mut child = Command::new("printf")
            .arg("%s")
            .arg(serde_json::to_string(&Ok::<_, String>(Some(forged))).unwrap())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let reply = finish_worker(&mut child, WALL_LIMIT).unwrap().unwrap();
        validate(&reply, &field, false).unwrap();
        assert_eq!(validate_site(&reply, 1, Some(8)), Err("invalid_pc"));

        result.return_offsets = vec![2];
        assert_eq!(validate(&result, &field, false), Err("invalid_pc"));
        result.return_offsets.clear();
        result.type_name = "CANARY".into();
        assert_eq!(validate(&result, &field, false), Err("unsupported_type"));
        result.type_name = "c_string".into();
        result.value_type = ValueType::CString;
        assert_eq!(validate(&result, &field, false), Err("unsupported_type"));
        result.operand = Operand::RegisterAddress {
            register: 6,
            displacement: 65537,
        };
        assert_eq!(validate(&result, &field, true), Err("unsupported_location"));
    }
}
