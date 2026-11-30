use application_live_debugger::{
    artifact::MAX_ELF_BYTES,
    protocol::{Command, Request, Response, read_frame, write_frame},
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
    #[serde(default = "sample_default")]
    sample_percent: u8,
    #[serde(default = "cpu_default")]
    max_target_cpu_percent: u16,
    #[serde(default)]
    public_strings: HashMap<String, Vec<String>>,
}
fn cpu_default() -> u16 {
    95
}
fn sample_default() -> u8 {
    1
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
            let active: usize = entries
                .live
                .values()
                .filter(|s| s.pid == pid && s.active())
                .map(|s| s.cost)
                .sum();
            let reserved: usize = entries
                .pending
                .values()
                .filter(|(p, _)| *p == pid)
                .map(|(_, cost)| *cost)
                .sum();
            if active + reserved + job.cost > 5
                || entries.live.len() + entries.pending.len() >= MAX_SESSIONS
            {
                return Err("quota_exceeded");
            }
            entries.pending.insert(id, (pid, job.cost));
        }
        // Reserve before persisting permission. A slow disk holds only this admission.
        let result = self
            .audit
            .record(
                job.actor,
                json!({"action":"attach","stage":"requested","approval":job.context}),
            )
            .and_then(|()| start(job))
            .map(Arc::new);
        let mut entries = self.entries.lock().map_err(|_| "agent_failed")?;
        entries.pending.remove(&id);
        let live = result?;
        entries.live.insert(id, live.clone());
        drop(entries);
        live.snapshot()
    }

    fn dispatch(&self, state: &Mutex<State>, actor: u32, command: Command) -> Result<Value> {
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
                        self.audit.record(
                            actor,
                            json!({"action":"register","application":application_id,
                            "build_id":target.approval().artifact.build_id}),
                        )?;
                        target.revalidate()?;
                        state
                            .lock()
                            .map_err(|_| "agent_failed")?
                            .targets
                            .entry(application_id.clone())
                            .or_insert(target);
                        Ok(json!({"application_id":application_id,"registered":true}))
                    }
                    Prepared::Attach(job) => self.attach(*job),
                }
            }
        })();
        if let Err(reason) = result {
            self.audit.denied(actor, reason);
        }
        result
    }
}

struct State {
    policy: Policy,
    targets: HashMap<String, Arc<Target>>,
    resolutions: HashMap<Field, Resolution>,
    audit: Arc<Audit>,
    object: Arc<Vec<u8>>,
    next_id: u64,
    protection_dir: PathBuf,
    performance_trips: HashMap<u32, Arc<std::sync::atomic::AtomicBool>>,
}
impl State {
    fn prepare(&mut self, actor: u32, command: Command) -> Result<Prepared> {
        match command {
            Command::Status(_) | Command::Cancel(_) => Err("invalid_request"),
            Command::Register { application_id } => {
                let app = self
                    .policy
                    .applications
                    .iter()
                    .find(|a| a.actor_uid == actor && a.application_id == application_id)
                    .ok_or("unauthorized")?;
                if let Some(target) = self.targets.get(&application_id) {
                    target.revalidate()?;
                    return Ok(Prepared::Reply(
                        json!({"application_id":application_id,"registered":true}),
                    ));
                }
                let target = Target::register(app.approval.clone())?;
                Ok(Prepared::Register(application_id, Arc::new(target)))
            }
            command @ (Command::Resolve(_) | Command::Inspect(_)) => {
                let attach = matches!(command, Command::Inspect(_));
                let (Command::Resolve(input) | Command::Inspect(input)) = command else {
                    unreachable!()
                };
                let app = self
                    .policy
                    .applications
                    .iter()
                    .find(|a| a.actor_uid == actor && a.application_id == input.application_id())
                    .ok_or("unauthorized")?;
                let target = self
                    .targets
                    .get(&app.application_id)
                    .ok_or("unregistered_target")?
                    .clone();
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
                let public_strings = app.public_strings.get(&grant.field.variable);
                let resolved = match self.resolutions.entry(grant.field.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                    std::collections::hash_map::Entry::Vacant(entry) => entry
                        .insert(application_live_debugger::parser_guard::resolve(
                            &target,
                            grant.field,
                            public_strings.is_some(),
                        )?)
                        .clone(),
                };
                if !attach {
                    return Ok(Prepared::Reply(
                        json!({"status":"available","variable":grant.field.variable,"type":resolved.type_name,"location":grant.field.location}),
                    ));
                }
                let cost = if matches!(grant.field.location, Location::FunctionReturn {}) {
                    2
                } else {
                    1
                };
                let id = self.next_id;
                self.next_id = self.next_id.checked_add(1).ok_or("quota_exceeded")?;
                let context = json!({"session_id":id,"application":app.application_id,"pid":app.approval.pid,"target_uid":app.approval.uid,"build_id":app.approval.artifact.build_id,"function":grant.field.function,"variable":grant.field.variable,"location":grant.field.location,"actor":actor,"policy":self.policy.policy_id});
                Ok(Prepared::Attach(Box::new(capture::Capture {
                    id,
                    actor,
                    cost,
                    target,
                    object: self.object.clone(),
                    resolution: resolved,
                    context,
                    seconds: grant.duration_seconds,
                    events: grant.max_events,
                    sample: app.sample_percent,
                    cpu_limit: app.max_target_cpu_percent,
                    performance_trip,
                    protection_dir: self.protection_dir.clone(),
                    returns: cost == 2,
                    public_strings: public_strings.cloned().unwrap_or_default(),
                    audit: self.audit.clone(),
                })))
            }
        }
    }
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
    if policy.version != 1 || !valid_id(&policy.policy_id) || policy.applications.len() > 32 {
        return Err("invalid_policy");
    }
    let mut seen = std::collections::HashSet::new();
    for app in &policy.applications {
        if !valid_id(&app.application_id)
            || !seen.insert(&app.application_id)
            || app.fields.len() > 128
            || !(1..=100).contains(&app.sample_percent)
            || app.max_target_cpu_percent == 0
        {
            return Err("invalid_policy");
        }
        for f in &app.fields {
            let name = f.variable.to_ascii_lowercase();
            if f.application_id != app.application_id
                || !valid_id(&f.variable)
                || !valid_id(&f.function)
                || [
                    "password",
                    "secret",
                    "credential",
                    "token",
                    "private_key",
                    "api_key",
                ]
                .iter()
                .any(|w| name.contains(w))
            {
                return Err("invalid_policy");
            }
        }
    }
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
    let audit = Arc::new(Audit::open(dir.clone(), policy.policy_id.clone())?);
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
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Ok(mut entries) = janitor.entries.try_lock() {
                if entries.live.values().any(|s| !s.healthy()) {
                    std::process::abort()
                }
                entries.live.retain(|_, s| !s.stale());
            }
        }
    });
    let readers = Arc::new(tokio::sync::Semaphore::new(16));
    let operations = Arc::new(tokio::sync::Semaphore::new(16));
    let controls = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (mut socket, _) = listener.accept().await.map_err(|_| "accept_failed")?;
        let Ok(peer) = socket.peer_cred() else {
            continue;
        };
        let actor = peer.uid();
        if !actors.contains(&actor) {
            let _ = write_frame(&mut socket, &Response::Error("unauthorized".into()), 512).await;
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
            let result = match request {
                Ok(Ok(request)) if request.version == 1 => {
                    let slots = match &request.command {
                        Command::Status(_) | Command::Cancel(_) => controls,
                        _ => operations,
                    };
                    match slots.try_acquire_owned() {
                        Ok(permit) => {
                            response_slot = Some(permit);
                            tokio::task::spawn_blocking(move || {
                                sessions.dispatch(&state, actor, request.command)
                            })
                            .await
                            .unwrap_or(Err("agent_failed"))
                        }
                        Err(_) => Err("quota_exceeded"),
                    }
                }
                _ => Err("invalid_request"),
            };
            let response = match result {
                Ok(v) => Response::Ok(v),
                Err(code) => Response::Error(code.into()),
            };
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                write_frame(&mut socket, &response, 512 * 1024),
            )
            .await;
            drop(response_slot);
        });
    }
}
