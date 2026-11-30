use super::{Audit, Result};
use ald_probe::{Mode, Operand, Plan, Session};
use application_live_debugger::{
    privacy::{FieldType, Sanitized, Width, sanitize},
    protocol::wire_code,
    resolver::{Operand as Resolved, Resolution, ValueType},
    target::Target,
};
use serde_json::{Value, json};
use std::{
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Capture {
    pub id: u64,
    pub actor: u32,
    pub cost: usize,
    pub target: Arc<Target>,
    pub object: Arc<Vec<u8>>,
    pub resolution: Resolution,
    pub context: Value,
    pub seconds: u8,
    pub events: u8,
    pub sample: u8,
    pub protection_dir: PathBuf,
    pub cpu_limit: u16,
    pub performance_trip: Arc<std::sync::atomic::AtomicBool>,
    pub returns: bool,
    pub public_strings: Vec<String>,
    pub audit: Arc<Audit>,
}
struct Report {
    state: &'static str,
    reason: Option<&'static str>,
    events: Vec<Value>,
    captured: u64,
    dropped: u64,
    detached: bool,
    finished: Option<Instant>,
    cancel: bool,
    wake: Option<UnixStream>,
    last_poll: Instant,
}
type Shared = Arc<(Mutex<Report>, Condvar)>;
pub(super) struct Live {
    pub actor: u32,
    pub pid: u32,
    pub cost: usize,
    pub budget: usize,
    context: Value,
    type_name: String,
    report: Shared,
}
impl Live {
    pub fn active(&self) -> bool {
        self.report.0.lock().map(|r| !r.detached).unwrap_or(true)
    }
    pub fn healthy(&self) -> bool {
        self.report
            .0
            .try_lock()
            .map(|r| r.finished.is_some() || r.last_poll.elapsed() < Duration::from_secs(3))
            .unwrap_or(true)
    }
    pub fn stale(&self) -> bool {
        self.report.0.lock().is_ok_and(|r| {
            r.finished
                .is_some_and(|t| t.elapsed() > Duration::from_secs(60))
        })
    }
    pub fn snapshot(&self) -> Result<Value> {
        let r = self.report.0.lock().map_err(|_| "agent_failed")?;
        Ok(json!({
            "version": 1,
            "session_id": self.context["session_id"],
            "status": r.state,
            "reason": r.reason.map(wire_code),
            "application_id": self.context["application"],
            "function": self.context["function"],
            "variable": self.context["variable"],
            "type": self.type_name,
            "build_id": self.context["build_id"],
            "location": self.context["location"],
            "events": r.events,
            "captured": r.captured,
            "not_captured": not_captured(&r.events),
            "dropped": r.dropped,
            "probe_detached": r.detached,
        }))
    }
    pub fn cancel(&self) -> Result<Value> {
        let mut r = self.report.0.lock().map_err(|_| "agent_failed")?;
        r.cancel = true;
        if !r.detached && r.finished.is_none() {
            r.state = "stopping";
            r.wake
                .as_ref()
                .ok_or("worker_failed")?
                .shutdown(std::net::Shutdown::Write)
                .map_err(|_| "worker_failed")?;
        }
        let (r, timeout) = self
            .report
            .1
            .wait_timeout_while(r, Duration::from_secs(2), |r| r.finished.is_none())
            .map_err(|_| "agent_failed")?;
        if timeout.timed_out() && r.finished.is_none() {
            return Err("detach_pending");
        }
        if r.reason == Some("audit_failed") {
            return Err("audit_failed");
        }
        drop(r);
        self.snapshot()
    }
}

const NOT_CAPTURED: [&str; 4] = ["read_failed", "redacted", "truncated", "unmatched_return"];

fn status_count(events: &[Value], status: &str) -> u64 {
    events
        .iter()
        .filter(|e| e["result"]["status"] == status)
        .count() as u64
}

/// Events that were delivered but carry no value, by event status (FR-109).
fn not_captured(events: &[Value]) -> Value {
    NOT_CAPTURED
        .iter()
        .map(|s| (s.to_string(), status_count(events, s).into()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

pub(super) fn start(job: Capture) -> Result<Live> {
    let spec = &job.resolution;
    let mode = if job.returns {
        Mode::Return
    } else if spec.value_type == ValueType::CString {
        Mode::CString
    } else {
        Mode::Scalar
    };
    let operand = match spec.operand {
        Resolved::RegisterBit(r) => Operand::RegisterBit(r),
        Resolved::Register(r) => Operand::Register(r),
        Resolved::RegisterAddress {
            register,
            displacement,
        } => Operand::RegisterAddress {
            register,
            displacement,
        },
        Resolved::RegisterValue {
            register,
            displacement,
        } => Operand::RegisterValue {
            register,
            displacement,
        },
        Resolved::Constant(v) => Operand::Constant(v),
    };
    let pid = job.target.approval().pid;
    let plan = Plan {
        session_id: job.id,
        pid,
        uid: job.target.approval().uid,
        start_time_ticks: job.target.approval().start_time_ticks,
        file_offset: spec.file_offset,
        duration_seconds: job.seconds,
        max_events: job.events,
        sample_percent: job.sample,
        width: spec.byte_width,
        operand,
        mode,
    };
    let monitor = super::protection::Monitor::new(pid)?;
    // The BPF deadline is computed inside attach, so it is never earlier than this + TTL.
    let attach_began = Instant::now();
    let session = Session::attach(&job.object, job.target.executable(), plan, || {
        job.target.revalidate_for_attach().is_ok()
            && super::protection::admission(&job.protection_dir, &job.performance_trip).is_ok()
    });
    let mut session = session?;
    let started = Instant::now();
    let ready = super::protection::admission(&job.protection_dir, &job.performance_trip)
        .and_then(|()| job.target.revalidate())
        .and_then(|()| UnixStream::pair().map_err(|_| "worker_failed"));
    let (wake, cancel) = match ready {
        Ok(pair) => pair,
        Err(code) => return Err(session.stop().map_or("detach_failed", |()| code)),
    };
    let report = Arc::new((
        Mutex::new(Report {
            state: "active",
            reason: None,
            events: Vec::new(),
            captured: 0,
            dropped: 0,
            detached: false,
            finished: None,
            cancel: false,
            wake: Some(wake),
            last_poll: Instant::now(),
        }),
        Condvar::new(),
    ));
    let shared = report.clone();
    let (actor, cost, budget, context, type_name) = (
        job.actor,
        job.cost,
        usize::from(job.events),
        job.context.clone(),
        spec.type_name.clone(),
    );
    let clock = Clock {
        attach_began,
        started,
    };
    thread::Builder::new()
        .name("ald-capture".into())
        .spawn(move || run(job, session, shared, clock, cancel, monitor))
        .map_err(|_| "worker_failed")?;
    Ok(Live {
        actor,
        pid,
        cost,
        budget,
        context,
        type_name,
        report,
    })
}

fn drain(session: &mut Session, job: &Capture, report: &Shared) -> Result<()> {
    let strings = job
        .public_strings
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let width = match job.resolution.byte_width {
        1 => Width::Byte,
        2 => Width::Word,
        4 => Width::Dword,
        8 => Width::Qword,
        _ => return Err("unsupported_type"),
    };
    let mut events = Vec::new();
    while let Some(raw) = session.next()? {
        if raw.session_id != job.id
            || usize::from(raw.len) > raw.data.len()
            || events.len() >= usize::from(job.events)
        {
            return Err("invalid_event");
        }
        let payload = match raw.status {
            ald_probe::CAPTURED => {
                let ty = match job.resolution.value_type {
                    ValueType::Bool => FieldType::Bool,
                    ValueType::Signed => FieldType::Signed(width),
                    ValueType::Unsigned => FieldType::Unsigned(width),
                    ValueType::CString => FieldType::CString {
                        public_literals: &strings,
                    },
                };
                serde_json::to_value(sanitize(ty, &raw.data[..raw.len.into()]))
                    .map_err(|_| "invalid_event")?
            }
            ald_probe::READ_FAILED => json!(Sanitized::ReadFailed),
            ald_probe::TRUNCATED => json!(Sanitized::Truncated),
            ald_probe::UNMATCHED => json!({"status":"unmatched_return"}),
            _ => return Err("invalid_event"),
        };
        events.push(json!({
            "session_id": job.id,
            "build_id": job.context["build_id"],
            "application_id": job.context["application"],
            "function": job.context["function"],
            "location": job.context["location"],
            "type": job.resolution.type_name,
            "timestamp_ns": raw.timestamp_ns,
            "duration_ns": raw.duration_ns,
            "result": payload,
        }));
    }
    if !events.is_empty() {
        job.target.revalidate()?;
        if session.revoked()? {
            return Err("target_changed");
        }
    }
    let (_, drops) = session.counts()?;
    let mut r = report.0.lock().map_err(|_| "worker_failed")?;
    if r.events.len() + events.len() > usize::from(job.events) {
        return Err("invalid_event");
    }
    r.events.extend(events);
    r.captured = status_count(&r.events, "captured");
    r.dropped = drops;
    r.last_poll = Instant::now();
    Ok(())
}

struct Clock {
    attach_began: Instant,
    started: Instant,
}

/// Drops seen once the BPF deadline may have passed can be post-expiry hits, so
/// they end the session as expired, not ring pressure. Either way `dropped` shows them.
fn drop_outcome(clock: &Clock, ttl: Duration) -> (&'static str, &'static str) {
    if clock.attach_began.elapsed() >= ttl {
        ("expired", "ttl")
    } else {
        ("completed", "ring_pressure")
    }
}

fn run(
    job: Capture,
    mut session: Session,
    report: Shared,
    clock: Clock,
    cancel: UnixStream,
    mut monitor: super::protection::Monitor,
) {
    let (started, ttl) = (clock.started, Duration::from_secs(job.seconds.into()));
    let finish = (|| -> Result<(&'static str, &'static str)> {
        loop {
            if report.0.lock().map_err(|_| "worker_failed")?.cancel {
                return Ok(("cancelled", "cancelled"));
            }
            if started.elapsed() >= ttl {
                return Ok(("expired", "ttl"));
            }
            monitor.check(&job.protection_dir, job.cpu_limit, &job.performance_trip)?;
            drain(&mut session, &job, &report)?;
            let (attempts, drops) = session.counts()?;
            if drops > 0 {
                return Ok(drop_outcome(&clock, ttl));
            }
            if attempts >= job.events.into() {
                return Ok(("completed", "event_budget"));
            }
            let mut fds = [
                libc::pollfd {
                    fd: session.ring_fd().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: cancel.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let remaining = ttl.saturating_sub(started.elapsed());
            let timeout = remaining.as_millis().min(250) as i32;
            // SAFETY: both descriptors and the two-entry array live throughout poll.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
            if ready < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                return Err("poll_failed");
            }
            if ready == 0 {
                job.target.revalidate()?;
                if session.revoked()? {
                    return Err("target_changed");
                }
            }
        }
    })();
    let mut outcome = finish;
    let detached = session.stop().is_ok();
    if !detached {
        outcome = Err("detach_failed")
    }
    if outcome.is_ok()
        && let Err(code) = drain(&mut session, &job, &report)
    {
        outcome = Err(code)
    }
    drop(session);
    let (mut state, mut reason) = outcome.unwrap_or_else(|code| ("failed", code));
    let record = {
        let Ok(mut r) = report.0.lock() else { return };
        if reason == "ttl" && r.events.is_empty() && r.dropped == 0 {
            reason = "no_hits";
        }
        // Kernel objects have already been dropped. Status and other sessions
        // can observe detach even if the audit device stops responding.
        r.detached = detached;
        r.state = state;
        r.reason = Some(reason);
        json!({
            "action": if reason == "cancelled" { "cancel" } else { "stop" },
            "approval": job.context, "status": state, "reason": reason,
            "captured": r.captured, "not_captured": not_captured(&r.events),
            "dropped": r.dropped, "probe_detached": detached,
        })
    };
    if job.audit.record(job.actor, record).is_err() {
        state = "failed";
        reason = "audit_failed";
    }
    if let Ok(mut r) = report.0.lock() {
        r.state = state;
        r.reason = Some(reason);
        r.finished = Some(Instant::now());
        r.wake.take();
        report.1.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_captured_events_count_as_captured() {
        let events: Vec<Value> = [
            "captured",
            "redacted",
            "read_failed",
            "captured",
            "unmatched_return",
        ]
        .iter()
        .map(|s| json!({"result": {"status": s}}))
        .collect();
        assert_eq!(status_count(&events, "captured"), 2);
        assert_eq!(
            not_captured(&events),
            json!({"read_failed":1,"redacted":1,"truncated":0,"unmatched_return":1})
        );
    }

    #[test]
    fn drops_after_the_possible_bpf_deadline_are_expiry() {
        let now = Instant::now();
        let clock = Clock {
            attach_began: now,
            started: now,
        };
        assert_eq!(
            drop_outcome(&clock, Duration::from_secs(30)),
            ("completed", "ring_pressure")
        );
        let old = Clock {
            attach_began: now - Duration::from_secs(31),
            started: now - Duration::from_secs(29),
        };
        assert_eq!(
            drop_outcome(&old, Duration::from_secs(30)),
            ("expired", "ttl")
        );
    }
}
