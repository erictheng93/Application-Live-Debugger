use application_live_debugger::{
    artifact::MAX_ELF_BYTES,
    builtin::VERSION as ADAPTER_VERSION,
    privacy::sensitive_name,
    protocol::{Command, Reply, Request, Response, read_frame, wire_code, write_frame},
    request::{Field, Location},
    resolver::Resolution,
    target::{Approval, Target},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Read,
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::UnixListener;
mod audit;
use audit::Audit;
mod capture;
mod protection;
pub(crate) mod watchdog;
use capture::{Live, start};

const MAX_SESSIONS: usize = 128;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    policy_id: String,
    applications: Vec<Application>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Application {
    application_id: String,
    actor_uid: u32,
    approval: Approval,
    fields: Vec<Field>,
    #[serde(default)]
    adapter_version: Option<u8>,
    /// Policy JSON gives a percentage (0.01..=100, in steps of 0.01); stored in units of 0.01%.
    #[serde(default = "sample_default", deserialize_with = "sample_rate")]
    sample_percent: u16,
    #[serde(default = "cpu_default")]
    max_target_cpu_percent: u16,
    #[serde(default)]
    public_strings: Vec<PublicStrings>,
    /// Reference to the operator's approval record, copied into every audit row.
    #[serde(default)]
    approval_ref: Option<String>,
}
/// Public C-string literals for exactly one approved field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicStrings {
    function: String,
    variable: String,
    location: Location,
    literals: Vec<String>,
}
impl PublicStrings {
    fn covers(&self, field: &Field) -> bool {
        self.function == field.function
            && self.variable == field.variable
            && self.location == field.location
    }
    fn covers_same(&self, other: &Self) -> bool {
        self.function == other.function
            && self.variable == other.variable
            && self.location == other.location
    }
}
fn cpu_default() -> u16 {
    95
}
fn sample_default() -> u16 {
    100
}
/// Anything that is not a whole number of 0.01% steps maps to 0, which validation refuses.
fn sample_rate<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u16, D::Error> {
    let percent = f64::deserialize(d)?;
    let steps = (percent * 100.0).round();
    Ok(
        if (percent * 100.0 - steps).abs() < 1e-6 && (1.0..=10_000.0).contains(&steps) {
            steps as u16
        } else {
            0
        },
    )
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'$' | b':'))
}

fn open_trusted(path: &Path, directory: bool) -> Result<File> {
    let absolute = std::path::absolute(path).map_err(|_| "untrusted_path")?;
    let mut parent = File::open("/").map_err(|_| "open_failed")?;
    let mut components = absolute.components().peekable();
    while let Some(component) = components.next() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err("untrusted_path"),
        };
        let last = components.peek().is_none();
        let want_dir = !last || directory;
        let at = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        let flags =
            libc::O_NOFOLLOW | libc::O_NONBLOCK | if want_dir { libc::O_DIRECTORY } else { 0 };
        parent = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(at)
            .map_err(|_| "open_failed")?;
        let meta = parent.metadata().map_err(|_| "read_failed")?;
        let sticky_ancestor = !last && meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 && !sticky_ancestor {
            return Err("untrusted_path");
        }
    }
    Ok(parent)
}

fn protected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = open_trusted(path, false)?;
    let meta = file.metadata().map_err(|_| "read_failed")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > limit as u64 {
        return Err("untrusted_file");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    if bytes.len() > limit {
        return Err("file_too_large");
    }
    Ok(bytes)
}

#[derive(Default)]
struct Registry {
    live: HashMap<u64, Arc<Live>>,
    // session id -> (pid, probe cost)
    pending: HashMap<u64, (u32, usize)>,
}

struct Sessions {
    entries: Mutex<Registry>,
    audit: Arc<Audit>,
}

enum Prepared {
    Reply(Value),
    Register(String, Arc<Target>),
    Attach(Box<capture::Capture>),
}

impl Sessions {
    fn owned(&self, actor: u32, id: u64) -> Result<Arc<Live>> {
        self.entries
            .lock()
            .map_err(|_| "agent_failed")?
            .live
            .get(&id)
            .filter(|live| live.actor == actor && !live.stale())
            .cloned()
            .ok_or("unauthorized")
    }

    fn attach(&self, job: capture::Capture) -> Result<Value> {
        let id = job.id;
        let pid = job.target.approval().pid;
        {
            let mut entries = self.entries.lock().map_err(|_| "agent_failed")?;
            entries.live.retain(|_, live| !live.stale());
            let cost = job.cost
                + entries
                    .live
                    .values()
                    .filter(|s| s.active())
                    .map(|s| (s.pid, s.cost))
                    .chain(entries.pending.values().copied())
                    .filter(|&(p, _)| p == pid)
                    .map(|(_, c)| c)
                    .sum::<usize>();
            if cost > 5 || entries.live.len() + entries.pending.len() >= MAX_SESSIONS {
                return Err("quota_exceeded");
            }
            entries.pending.insert(id, (pid, job.cost));
        }
        // Reserve before persisting permission. A slow disk holds only this admission.
        let (actor, context) = (job.actor, job.context.clone());
        let result = self
            .audit
            .record(
                actor,
                json!({"action":"attach","stage":"validated","approval":context}),
            )
            .and_then(|()| {
                start(job).inspect_err(|&code| {
                    // Close the validated record. A failure here changes nothing: no session exists.
                    let _ = self.audit.record(
                        actor,
                        json!({"action":"attach","stage":"failed","reason":code,
                               "probe_detached":code != "detach_failed","approval":context}),
                    );
                })
            })
            .map(Arc::new);
        let mut entries = self.entries.lock().map_err(|_| "agent_failed")?;
        entries.pending.remove(&id);
        let live = result?;
        entries.live.insert(id, live.clone());
        drop(entries);
        live.snapshot()
    }

    fn dispatch(&self, state: &Mutex<State>, actor: u32, command: Command) -> Result<Value> {
        let operation = match &command {
            Command::ListApprovedFields => "list_approved_fields",
            Command::Register { .. } => "register",
            Command::Resolve(_) => "resolve",
            Command::Inspect(_) | Command::Builtin(_) => "inspect",
            Command::Status(_) => "status",
            Command::Cancel(_) => "cancel",
        };
        let result = (|| match command {
            Command::Status(id) => self.owned(actor, id.session_id)?.snapshot(),
            Command::Cancel(id) => self.owned(actor, id.session_id)?.cancel(),
            other => {
                let prepared = state
                    .lock()
                    .map_err(|_| "agent_failed")?
                    .prepare(actor, other)?;
                match prepared {
                    Prepared::Reply(value) => Ok(value),
                    Prepared::Register(application_id, target) => {
                        let approval = target.approval();
                        self.audit.record(
                            actor,
                            json!({"action":"register","application":application_id,
                            "pid":approval.pid,"start_time_ticks":approval.start_time_ticks,
                            "boot_id":approval.boot_id,"target_uid":approval.uid,
                            "build_id":approval.artifact.build_id,"sha256":approval.artifact.sha256}),
                        )?;
                        target.revalidate()?;
                        let reply = registration(&application_id, &target);
                        state
                            .lock()
                            .map_err(|_| "agent_failed")?
                            .targets
                            .entry(application_id.clone())
                            .or_insert(target);
                        Ok(reply)
                    }
                    Prepared::Attach(job) => self.attach(*job),
                }
            }
        })();
        if let Err(reason) = result {
            self.audit.denied(actor, operation, reason);
        }
        result
    }
}

fn registration(application_id: &str, target: &Target) -> Value {
    let approval = target.approval();
    json!({"application_id":application_id,"registered":true,"pid":approval.pid,
        "boot_id":approval.boot_id,"start_time_ticks":approval.start_time_ticks,
        "build_id":approval.artifact.build_id,"sha256":approval.artifact.sha256})
}

struct State {
    policy: Policy,
    targets: HashMap<String, Arc<Target>>,
    resolutions: HashMap<(Field, bool), Resolution>,
    audit: Arc<Audit>,
    object: Arc<Vec<u8>>,
    next_id: u64,
    protection_dir: PathBuf,
    performance_trips: HashMap<u32, Arc<std::sync::atomic::AtomicBool>>,
}
impl State {
    fn prepare(&mut self, actor: u32, command: Command) -> Result<Prepared> {
        let builtin = match &command {
            Command::Builtin(request) => Some(request.probe),
            _ => None,
        };
        match command {
            Command::Status(_) | Command::Cancel(_) => Err("invalid_request"),
            Command::ListApprovedFields => {
                let mut applications = Vec::new();
                for app in self
                    .policy
                    .applications
                    .iter()
                    .filter(|app| app.actor_uid == actor)
                {
                    let fields: Vec<_> = app
                        .fields
                        .iter()
                        .map(|field| {
                            json!({
                                "function": field.function,
                                "variable": field.variable,
                                "location": field.location,
                            })
                        })
                        .collect();
                    applications.push(json!({
                        "application_id": app.application_id,
                        "registered": self.targets.contains_key(&app.application_id),
                        "adapter_version": app.adapter_version,
                        "fields": fields,
                    }));
                }
                Ok(Prepared::Reply(json!({"applications": applications})))
            }
            Command::Register { application_id } => {
                let app = self
                    .policy
                    .applications
                    .iter()
                    .find(|a| a.actor_uid == actor && a.application_id == application_id)
                    .ok_or("unauthorized")?;
                if let Some(target) = self.targets.get(&application_id) {
                    target.revalidate()?;
                    return Ok(Prepared::Reply(registration(&application_id, target)));
                }
                let target = Target::register(app.approval.clone())?;
                Ok(Prepared::Register(application_id, Arc::new(target)))
            }
            command @ (Command::Resolve(_) | Command::Inspect(_) | Command::Builtin(_)) => {
                let attach = !matches!(command, Command::Resolve(_));
                let input = match command {
                    Command::Resolve(input) | Command::Inspect(input) => input,
                    Command::Builtin(request) => {
                        if request.adapter_version != ADAPTER_VERSION {
                            return Err("version_mismatch");
                        }
                        serde_json::from_value(json!({"application_id":request.application_id,
                            "function":request.probe.symbol(),"variable":"measurement","location":{"kind":"function_entry"}}))
                            .map_err(|_| "invalid_request")?
                    }
                    _ => unreachable!(),
                };
                let app = self
                    .policy
                    .applications
                    .iter()
                    .find(|a| a.actor_uid == actor && a.application_id == input.application_id())
                    .ok_or("unauthorized")?;
                if builtin.is_some() && app.adapter_version != Some(ADAPTER_VERSION) {
                    return Err("version_mismatch");
                }
                let target = self
                    .targets
                    .get(&app.application_id)
                    .ok_or("unregistered_target")?
                    .clone();
                if input
                    .expected_target
                    .as_ref()
                    .is_some_and(|e| !e.matches(target.approval()))
                {
                    return Err("build_mismatch");
                }
                let grant = input.authorize(&app.fields)?;
                let performance_trip = self
                    .performance_trips
                    .entry(app.approval.pid)
                    .or_default()
                    .clone();
                if attach {
                    protection::admission(&self.protection_dir, &performance_trip)?;
                }
                target.revalidate()?;
                let public_strings = app.public_strings.iter().find(|p| p.covers(grant.field));
                let resolved = match self
                    .resolutions
                    .entry((grant.field.clone(), builtin.is_some()))
                {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                    std::collections::hash_map::Entry::Vacant(entry) => entry
                        .insert(application_live_debugger::parser_guard::resolve(
                            &target,
                            grant.field,
                            public_strings.is_some(),
                            builtin.is_some(),
                        )?)
                        .clone(),
                };
                if builtin.is_some() && (resolved.type_name != "u64" || resolved.byte_width != 8) {
                    return Err("unsupported_type");
                }
                let condition = grant
                    .condition
                    .map(|c| -> Result<_> {
                        Ok(ald_probe::Condition {
                            operator: c.op as u8,
                            signed: resolved.value_type
                                == application_live_debugger::resolver::ValueType::Signed,
                            constant: c.checked_value(resolved.value_type, resolved.byte_width)?,
                        })
                    })
                    .transpose()?;
                if !attach {
                    return Ok(Prepared::Reply(
                        json!({"status":"available","variable":grant.field.variable,"type":resolved.type_name,"location":grant.field.location,"pc":resolved.pc}),
                    ));
                }
                let returns = matches!(grant.field.location, Location::FunctionReturn {});
                let cost = if returns { 2 } else { 1 };
                let id = self.next_id;
                self.next_id = self.next_id.checked_add(1).ok_or("quota_exceeded")?;
                let approval = &app.approval;
                let mut context = json!({"session_id":id,"application":app.application_id,
                    "approval_ref":app.approval_ref,"pid":approval.pid,"start_time_ticks":approval.start_time_ticks,
                    "boot_id":approval.boot_id,"target_uid":approval.uid,"build_id":approval.artifact.build_id,
                    "sha256":approval.artifact.sha256,"function":grant.field.function,"variable":grant.field.variable,
                    "location":grant.field.location,"duration_seconds":grant.duration_seconds,
                    "max_events":grant.max_events,"actor":actor,"policy":self.policy.policy_id});
                if let Some(c) = grant.condition {
                    context["condition"] = json!(c);
                }
                if let Some(probe) = builtin {
                    context["builtin"] = json!(probe);
                    context["adapter_version"] = json!(ADAPTER_VERSION);
                }
                Ok(Prepared::Attach(Box::new(capture::Capture {
                    id,
                    actor,
                    cost,
                    target,
                    object: self.object.clone(),
                    resolution: resolved,
                    condition,
                    builtin,
                    context,
                    seconds: grant.duration_seconds,
                    events: grant.max_events,
                    sample: app.sample_percent,
                    cpu_limit: app.max_target_cpu_percent,
                    performance_trip,
                    protection_dir: self.protection_dir.clone(),
                    returns,
                    public_strings: public_strings
                        .map(|p| p.literals.clone())
                        .unwrap_or_default(),
                    audit: self.audit.clone(),
                })))
            }
        }
    }
}

/// The CPU limit is a share of one core summed over the target's threads. With
/// every configured CPU busy the target reaches 100 x CPUs, so a limit there or
/// above can never stop a capture (SEC-06).
fn cpu_ceiling() -> u32 {
    // SAFETY: sysconf reads a constant system parameter.
    u32::try_from(unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) }).unwrap_or(0) * 100
}

fn validate_policy(policy: &Policy) -> Result<()> {
    if policy.version != 1 || !valid_id(&policy.policy_id) || policy.applications.len() > 32 {
        return Err("invalid_policy");
    }
    let mut seen = std::collections::HashSet::new();
    for app in &policy.applications {
        if !valid_id(&app.application_id)
            || !seen.insert(&app.application_id)
            || app.adapter_version.is_some_and(|v| v != ADAPTER_VERSION)
            || app.fields.len() > 128
            || !(1..=10_000).contains(&app.sample_percent)
            || app.max_target_cpu_percent == 0
            || u32::from(app.max_target_cpu_percent) >= cpu_ceiling()
            || app.approval_ref.as_deref().is_some_and(|r| !valid_id(r))
            || app.public_strings.iter().any(|p| {
                p.literals.len() > 32
                    || app.fields.iter().filter(|f| p.covers(f)).count() != 1
                    || app
                        .public_strings
                        .iter()
                        .filter(|q| q.covers_same(p))
                        .count()
                        != 1
            })
        {
            return Err("invalid_policy");
        }
        for f in &app.fields {
            if f.application_id != app.application_id
                || !valid_id(&f.variable)
                || f.variable.split('.').count() > 4
                || f.variable.split('.').any(str::is_empty)
                || !valid_id(&f.function)
            {
                return Err("invalid_policy");
            }
            if sensitive_name(&f.variable) || sensitive_name(&f.function) {
                // The whole policy is refused, so the administrator must be told which entry.
                eprintln!("sensitive_field: {}.{}", f.function, f.variable);
                return Err("invalid_policy");
            }
        }
    }
    Ok(())
}

/// A panic can leave a session report or the registry half-updated behind a
/// poisoned lock that still holds quota. Abort instead: the kernel then releases
/// every probe (links and maps are FD-owned, never pinned) and the exit is visible.
fn abort_on_panic() {
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map(|l| (l.file(), l.line()));
        // Never print the payload: it may format captured data.
        eprintln!("agent_failed: panic at {at:?}");
        std::process::abort();
    }));
}

pub async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.as_slice() == [std::ffi::OsString::from("--check-kernel")] {
        ald_probe::verify_kernel()?;
        println!("supported_kernel_registers");
        return Ok(());
    }
    if args.len() != 3 {
        return Err("usage: ald-agent POLICY BPF_OBJECT RUNTIME_DIRECTORY");
    }
    ald_probe::verify_kernel()?;
    abort_on_panic();
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        return Err("privacy_unavailable");
    }
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err("privacy_unavailable");
    }
    let policy: Policy = serde_json::from_slice(&protected(Path::new(&args[0]), 1024 * 1024)?)
        .map_err(|_| "invalid_policy")?;
    validate_policy(&policy)?;
    let object = Arc::new(protected(
        Path::new(&args[1]),
        MAX_ELF_BYTES.min(8 * 1024 * 1024),
    )?);
    let lock = open_trusted(Path::new(&args[2]), true)?;
    let meta = lock.metadata().map_err(|_| "invalid_runtime_directory")?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("invalid_runtime_directory");
    }
    let dir = PathBuf::from(format!("/proc/self/fd/{}", lock.as_raw_fd()));
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("agent_already_running");
    }
    let path = dir.join("agent.sock");
    use std::os::unix::fs::FileTypeExt;
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket()) {
        fs::remove_file(&path).map_err(|_| "bind_failed")?
    }
    let listener = UnixListener::bind(&path).map_err(|_| "bind_failed")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).map_err(|_| "bind_failed")?;
    watchdog::start()?;
    let mut seed = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|_| "entropy_failed")?;
    let actors: std::collections::HashSet<_> =
        policy.applications.iter().map(|a| a.actor_uid).collect();
    let audit = Arc::new(Audit::open(
        dir.clone(),
        policy.policy_id.clone(),
        actors.len(),
    )?);
    let sessions = Arc::new(Sessions {
        entries: Mutex::new(Registry::default()),
        audit: audit.clone(),
    });
    let state = Arc::new(Mutex::new(State {
        policy,
        targets: HashMap::new(),
        performance_trips: HashMap::new(),
        protection_dir: dir,
        resolutions: HashMap::new(),
        audit,
        object,
        next_id: (u64::from_ne_bytes(seed) & ((1 << 52) - 1)) + 1,
    }));
    let janitor = sessions.clone();
    tokio::spawn(async move {
        let interval = Duration::from_secs(1);
        let mut observer = watchdog::Observation::new(interval);
        loop {
            tokio::time::sleep(interval).await;
            observer.tick(std::time::Instant::now());
            if let Ok(mut entries) = janitor.entries.try_lock() {
                if entries.live.values().any(|s| !s.healthy(&observer)) {
                    eprintln!("agent_failed: capture poll stalled");
                    std::process::abort()
                }
                entries.live.retain(|_, s| !s.stale());
            }
        }
    });
    let readers = Arc::new(tokio::sync::Semaphore::new(16));
    let operations = Arc::new(tokio::sync::Semaphore::new(16));
    let controls = Arc::new(tokio::sync::Semaphore::new(16));
    let mut accept_errors = 0u32;
    loop {
        let mut socket = match listener.accept().await {
            Ok((socket, _)) => {
                accept_errors = 0;
                socket
            }
            // EMFILE, ENFILE, ENOMEM, ECONNABORTED: back off; live sessions keep running.
            // Exit only if accept never recovers (about 10 s), so a supervisor can restart.
            Err(_) if accept_errors < 200 => {
                accept_errors += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(_) => return Err("accept_failed"),
        };
        let Ok(peer) = socket.peer_cred() else {
            continue;
        };
        let actor = peer.uid();
        if !actors.contains(&actor) {
            let reply = Reply::new(Response::Error("unauthorized".into()));
            let _ = write_frame(&mut socket, &reply, 512).await;
            continue;
        }
        let Ok(reader) = readers.clone().try_acquire_owned() else {
            continue;
        };
        let state = state.clone();
        let sessions = sessions.clone();
        let operations = operations.clone();
        let controls = controls.clone();
        tokio::spawn(async move {
            let request = tokio::time::timeout(
                Duration::from_secs(2),
                read_frame::<Request>(&mut socket, 8192),
            )
            .await;
            drop(reader);
            let mut response_slot = None;
            let mut reply_limit = 512;
            let result = match request.map(|r| r.and_then(Request::accept)) {
                Ok(Ok(command)) => {
                    reply_limit = command.reply_limit();
                    let slots = match &command {
                        Command::Status(_) | Command::Cancel(_) => controls,
                        _ => operations,
                    };
                    match slots.try_acquire_owned() {
                        Ok(permit) => {
                            response_slot = Some(permit);
                            tokio::task::spawn_blocking(move || {
                                sessions.dispatch(&state, actor, command)
                            })
                            .await
                            .unwrap_or(Err("agent_failed"))
                        }
                        Err(_) => Err("quota_exceeded"),
                    }
                }
                Ok(Err("version_mismatch")) => Err("version_mismatch"),
                _ => Err("invalid_request"),
            };
            let response = match result {
                Ok(v) => Response::Ok(v),
                Err(code) => Response::Error(wire_code(code).into()),
            };
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                write_frame(&mut socket, &Reply::new(response), reply_limit),
            )
            .await;
            drop(response_slot);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(function: &str, variable: &str) -> Value {
        json!({"application_id":"a","function":function,"variable":variable,
               "location":{"kind":"function_entry"}})
    }

    fn policy(extra: Value) -> Result<Policy> {
        let mut app = json!({"application_id":"a","actor_uid":1000,
            "approval":{"boot_id":"b","pid":2,"uid":1001,"start_time_ticks":3,
                        "artifact":{"build_id":"i","sha256":"s"}},
            "fields":[field("observe_text","value"), field("observe_other","value")]});
        for (k, v) in extra.as_object().unwrap() {
            app[k] = v.clone();
        }
        let policy: Policy =
            serde_json::from_value(json!({"version":1,"policy_id":"p","applications":[app]}))
                .map_err(|_| "invalid_policy")?;
        validate_policy(&policy).map(|()| policy)
    }

    #[test]
    fn public_strings_apply_to_one_approved_field_only() {
        let scoped = json!({"function":"observe_text","variable":"value",
                            "location":{"kind":"function_entry"},"literals":["ready"]});
        let loaded = policy(json!({"public_strings":[scoped.clone()]})).unwrap();
        let app = &loaded.applications[0];
        let matches: Vec<_> = app
            .fields
            .iter()
            .filter(|f| app.public_strings.iter().any(|p| p.covers(f)))
            .map(|f| f.function.as_str())
            .collect();
        assert_eq!(matches, ["observe_text"]);
        // The former variable-keyed map granted every field named `value`; it is refused.
        assert!(policy(json!({"public_strings":{"value":["ready"]}})).is_err());
        let mut unapproved = scoped.clone();
        unapproved["function"] = json!("observe_missing");
        assert!(policy(json!({"public_strings":[unapproved]})).is_err());
        assert!(policy(json!({"public_strings":[scoped.clone(), scoped]})).is_err());
    }

    #[test]
    fn sample_percent_accepts_hundredths_from_one_hundredth_to_all() {
        let rate = |v: Value| {
            policy(json!({"sample_percent": v})).map(|p| p.applications[0].sample_percent)
        };
        assert_eq!(
            policy(json!({})).unwrap().applications[0].sample_percent,
            100
        );
        for (percent, rate_units) in [
            (json!(0.01), 1),
            (json!(0.3), 30),
            (json!(0.29), 29),
            (json!(1), 100),
            (json!(1.0), 100),
            (json!(33.33), 3333),
            (json!(99.99), 9999),
            (json!(100), 10_000),
        ] {
            assert_eq!(rate(percent.clone()), Ok(rate_units), "{percent}");
        }
        for percent in [
            json!(0),
            json!(0.0),
            json!(0.009),
            json!(0.005),
            json!(0.015),
            json!(0.305),
            json!(-1),
            json!(100.01),
            json!(101),
            json!(1e9),
            json!("1"),
            json!(null),
        ] {
            assert!(rate(percent.clone()).is_err(), "{percent}");
        }
    }

    #[test]
    fn cpu_limit_must_be_reachable_on_this_host() {
        let limit = |v: u32| policy(json!({ "max_target_cpu_percent": v }));
        let ceiling = cpu_ceiling();
        assert!(ceiling >= 100);
        // Above one core is valid for multi-threaded targets on multi-CPU hosts.
        assert!(limit(95).is_ok() && limit((ceiling - 1).min(u16::MAX.into())).is_ok());
        assert!(limit(0).is_err() && limit(ceiling).is_err());
    }

    #[test]
    fn sensitive_names_and_bad_approval_refs_fail_policy_load() {
        assert!(policy(json!({"approval_ref":"CHG-1234"})).is_ok());
        assert!(policy(json!({"approval_ref":"no spaces"})).is_err());
        for (function, variable) in [
            ("observe_text", "session_token"),
            ("verify_pin", "value"),
            ("observe_text", "cardNumber"),
            ("load", "private_key"),
        ] {
            assert!(
                policy(json!({"fields":[field(function, variable)]})).is_err(),
                "{function}.{variable}"
            );
        }
    }

    #[test]
    fn a_panic_aborts_the_agent_without_printing_its_payload() {
        if std::env::var_os("ALD_PANIC_CHILD").is_some() {
            abort_on_panic();
            let report = Arc::new(Mutex::new(()));
            let held = report.clone();
            let _ = std::thread::spawn(move || {
                let _guard = held.lock();
                panic!("test-private-field-canary-810f30");
            })
            .join();
            // Reached only if the hook did not abort: the lock is now poisoned.
            std::process::exit(if report.is_poisoned() { 3 } else { 4 });
        }
        use std::os::unix::process::ExitStatusExt;
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "agent::tests::a_panic_aborts_the_agent_without_printing_its_payload",
                "--nocapture",
            ])
            .env("ALD_PANIC_CHILD", "1")
            .output()
            .unwrap();
        assert_eq!(child.status.signal(), Some(libc::SIGABRT), "{child:?}");
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(stderr.contains("agent_failed: panic"), "{stderr}");
        assert!(!stderr.contains("canary"), "{stderr}");
    }
}
