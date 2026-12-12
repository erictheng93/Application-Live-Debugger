//! Unprivileged HTTP transport. Only the local agent speaks to the probe.
mod export;
mod registry;
mod spec;
mod store;
mod stream;
use application_live_debugger::{
    protocol::{self, Command, SessionId},
    request::{Field, Inspect},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};
use store::Store;
use tokio::sync::{Mutex, Semaphore};
use tower_http::services::ServeFile;

type Result<T> = std::result::Result<T, ErrCode>;
#[derive(Debug)]
struct ErrCode(&'static str);
impl From<rusqlite::Error> for ErrCode {
    fn from(_: rusqlite::Error) -> Self {
        Self("audit_failed")
    }
}
impl IntoResponse for ErrCode {
    fn into_response(self) -> Response {
        let status = match self.0 {
            "unauthenticated" => StatusCode::UNAUTHORIZED,
            "unauthorized" => StatusCode::FORBIDDEN,
            "quota_exceeded" => StatusCode::TOO_MANY_REQUESTS,
            "audit_failed"
            | "agent_failed"
            | "resolver_unavailable"
            | "agent_unavailable"
            | "agent_timeout" => StatusCode::SERVICE_UNAVAILABLE,
            "build_mismatch" => StatusCode::CONFLICT,
            _ => StatusCode::BAD_REQUEST,
        };
        (status,Json(json!({"error":if self.0=="unauthenticated"{"unauthorized"}else{protocol::wire_code(self.0)}}))).into_response()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    audience: String,
    public_key: PathBuf,
    database: PathBuf,
    symbol_directory: PathBuf,
    artifact_tool: PathBuf,
    dashboard: PathBuf,
    actors: HashMap<String, Grant>,
    applications: HashMap<String, Application>,
    #[serde(default = "day")]
    snapshot_seconds: i64,
    #[serde(default = "quarter")]
    audit_seconds: i64,
    otlp_collector: Option<std::net::SocketAddr>,
}
fn day() -> i64 {
    86400
}
fn quarter() -> i64 {
    90 * day()
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    role: Role,
    applications: Vec<String>,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Viewer,
    Operator,
    Admin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Application {
    pid: u32,
    start_time_ticks: u64,
    boot_id: String,
    build_id: String,
    sha256: String,
    approver: String,
    approval_reviewer: Option<String>,
    fields: Vec<Field>,
    source_revision: String,
    source_sha256: Option<String>,
    source: Option<PathBuf>,
    timeline: Option<TimelineFile>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimelineFile {
    path: PathBuf,
    sha256: String,
    /// Trusted capture start, so every event expires within the retention window.
    started_at: u64,
}
impl Application {
    fn identity(&self, id: &str) -> Value {
        json!({"application_id":id,"pid":self.pid,"start_time_ticks":self.start_time_ticks,"boot_id":self.boot_id,"build_id":self.build_id,"sha256":self.sha256})
    }
}
#[derive(Clone, Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
}
struct Service {
    config: Config,
    key: DecodingKey,
    validation: Validation,
    db: Store,
    admission: Mutex<()>,
    streams: Arc<Semaphore>,
    actor_streams: HashMap<String, Arc<Semaphore>>,
    uploads: Semaphore,
    resolves: Semaphore,
    timelines: Arc<Semaphore>,
    exporter: Option<tokio::sync::mpsc::Sender<Value>>,
}
type App = Arc<Service>;
impl Service {
    fn new(c: Config) -> Result<App> {
        if !(1..=day()).contains(&c.snapshot_seconds)
            || !(1..=quarter()).contains(&c.audit_seconds)
            || c.issuer.is_empty()
            || c.audience.is_empty()
        {
            return Err(ErrCode("invalid_request"));
        }
        for (id, a) in &c.applications {
            if a.pid == 0
                || a.start_time_ticks == 0
                || a.boot_id.is_empty()
                || a.build_id.is_empty()
                || !a.build_id.bytes().all(|x| x.is_ascii_hexdigit())
                || a.source_revision.trim().is_empty()
                || a.approver.trim().is_empty()
                || a.approval_reviewer.as_ref().is_some_and(|reviewer| {
                    !c.actors
                        .get(reviewer)
                        .is_some_and(|g| g.role == Role::Admin && g.applications.contains(id))
                })
                || !registry::digest(&a.sha256)
                || a.timeline
                    .as_ref()
                    .is_some_and(|v| !registry::digest(&v.sha256))
                || a.source_sha256.is_some() != a.source.is_some()
                || a.source_sha256
                    .as_ref()
                    .is_some_and(|v| !registry::digest(v))
                || a.fields.iter().any(|f| &f.application_id != id)
            {
                return Err(ErrCode("invalid_request"));
            }
        }
        let key = DecodingKey::from_rsa_pem(
            &std::fs::read(&c.public_key).map_err(|_| ErrCode("invalid_request"))?,
        )
        .map_err(|_| ErrCode("invalid_request"))?;
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&[&c.issuer]);
        v.set_audience(&[&c.audience]);
        v.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
        v.validate_nbf = true;
        v.leeway = 0;
        let db = Store::open(&c.database, c.snapshot_seconds)?;
        db.prune(c.snapshot_seconds, c.audit_seconds)?;
        Ok(Arc::new(Self {
            key,
            validation: v,
            exporter: export::start(c.otlp_collector)?,
            actor_streams: c
                .actors
                .keys()
                .map(|actor| (actor.clone(), Arc::new(Semaphore::new(4))))
                .collect(),
            config: c,
            db,
            admission: Mutex::new(()),
            streams: Arc::new(Semaphore::new(32)),
            uploads: Semaphore::new(1),
            resolves: Semaphore::new(2),
            timelines: Arc::new(Semaphore::new(2)),
        }))
    }
    fn grant(&self, c: &Claims) -> Result<&Grant> {
        if self.db.revoked(&c.sub)? || c.exp <= now() {
            return Err(ErrCode("unauthorized"));
        }
        self.config
            .actors
            .get(&c.sub)
            .ok_or(ErrCode("unauthorized"))
    }
    fn app(&self, c: &Claims, id: &str) -> Result<&Application> {
        if !self.grant(c)?.applications.iter().any(|a| a == id) {
            return Err(ErrCode("unauthorized"));
        }
        self.config
            .applications
            .get(id)
            .ok_or(ErrCode("unauthorized"))
    }
    fn session(&self, c: &Claims, id: u64) -> Result<Value> {
        let (app, build, v) = self.db.owned(id, &c.sub)?;
        if self.app(c, &app)?.build_id != build {
            return Err(ErrCode("build_mismatch"));
        }
        Ok(v)
    }
    fn verified(&self, id: &str, a: &Application) -> Result<()> {
        if !self
            .db
            .symbols(id, &a.sha256, &a.build_id, &a.source_revision)?
        {
            return Err(ErrCode("no_debug_info"));
        }
        Ok(())
    }
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
async fn auth(State(s): State<App>, mut r: Request, next: Next) -> Result<Response> {
    let token = r
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ErrCode("unauthenticated"))?;
    let c = decode::<Claims>(token, &s.key, &s.validation)
        .map_err(|_| ErrCode("unauthenticated"))?
        .claims;
    if let Err(e) = s.grant(&c) {
        if e.0 == "unauthorized" && s.config.actors.contains_key(&c.sub) {
            s.db.denied(&c.sub)?;
        }
        return Err(e);
    }
    let actor = c.sub.clone();
    r.extensions_mut().insert(c);
    let mut resp = next.run(r).await;
    if resp.status() == StatusCode::FORBIDDEN {
        s.db.denied(&actor)?;
    }
    if resp.status().is_client_error()
        && !resp
            .headers()
            .get("content-type")
            .is_some_and(|h| h == "application/json")
    {
        return Err(ErrCode("invalid_request"));
    }
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    Ok(resp)
}
async fn me(State(s): State<App>, Extension(c): Extension<Claims>) -> Result<Json<Value>> {
    Ok(Json(json!({"actor":c.sub,"role":s.grant(&c)?.role})))
}
async fn applications(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
) -> Result<Json<Vec<Value>>> {
    Ok(Json(
        s.grant(&c)?
            .applications
            .iter()
            .filter_map(|id| s.config.applications.get(id).map(|a| a.identity(id)))
            .collect(),
    ))
}
async fn probes() -> Json<Value> {
    Json(application_live_debugger::builtin::Builtin::catalog())
}
async fn build(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let a = s.app(&c, &id)?;
    let mut v = a.identity(&id);
    v["fields"] = json!(a.fields);
    v["source_revision"] = json!(a.source_revision);
    v["source_sha256"] = json!(a.source_sha256);
    Ok(Json(v))
}
/// The previous agent and persisted snapshots placed the kernel TID on the event.
fn session_event_shape(mut value: Value) -> Value {
    if let Some(events) = value.get_mut("events").and_then(Value::as_array_mut) {
        for event in events.iter_mut().filter_map(Value::as_object_mut) {
            if let Some(tid) = event.remove("thread_id")
                && !event.contains_key("execution")
                && tid
                    .as_i64()
                    .is_some_and(|n| (1..=i64::from(i32::MAX)).contains(&n))
            {
                event.insert("execution".into(), json!({"thread_id":tid}));
            }
        }
    }
    value
}

async fn call(cmd: Command) -> Result<Value> {
    protocol::call(cmd)
        .await
        .map(session_event_shape)
        .map_err(|e| ErrCode(protocol::wire_code(&e)))
}
async fn check_agent(id: &str, a: &Application) -> Result<()> {
    let r = call(Command::Register {
        application_id: id.to_owned(),
    })
    .await?;
    let expected = a.identity(id);
    for k in [
        "application_id",
        "pid",
        "boot_id",
        "start_time_ticks",
        "build_id",
        "sha256",
    ] {
        if expected[k] != r[k] {
            return Err(ErrCode("build_mismatch"));
        }
    }
    Ok(())
}
type Payload = std::result::Result<Json<Value>, axum::extract::rejection::JsonRejection>;
fn reviewed_plan(
    a: &Application,
    request: &application_live_debugger::request::AuthorizedField<'_>,
    actor: &str,
    role: Role,
) -> Result<(Value, String)> {
    use sha2::{Digest, Sha256};
    let plan = json!({"version":1, "mode":"dynamic", "role":role, "actor":actor,
        "reviewer":a.approval_reviewer, "configured_approver":a.approver, "target":a.identity(&request.field.application_id),
        "source_revision":a.source_revision, "source_sha256":a.source_sha256,
        "field":request.field, "duration_seconds":request.duration_seconds, "max_events":request.max_events});
    let digest = hex::encode(Sha256::digest(
        serde_json::to_vec(&plan).map_err(|_| ErrCode("invalid_request"))?,
    ));
    Ok((plan, digest))
}

async fn approve(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(actor): Path<String>,
    body: Payload,
) -> Result<Json<Value>> {
    if s.grant(&c)?.role != Role::Admin || actor == c.sub {
        return Err(ErrCode("unauthorized"));
    }
    let Json(v) = body.map_err(|_| ErrCode("invalid_request"))?;
    let id = v["application_id"]
        .as_str()
        .ok_or(ErrCode("invalid_request"))?;
    let a = s.app(&c, id)?;
    let recipient = s.config.actors.get(&actor).ok_or(ErrCode("unauthorized"))?;
    if a.approval_reviewer.as_deref() != Some(&c.sub)
        || recipient.role == Role::Viewer
        || !recipient.applications.iter().any(|app| app == id)
        || s.db.revoked(&actor)?
    {
        return Err(ErrCode("unauthorized"));
    }
    let request = authorized(&v, a)?;
    s.verified(id, a)?;
    check_agent(id, a).await?;
    let _guard = s.admission.lock().await;
    s.grant(&c)?;
    if s.db.revoked(&actor)? {
        return Err(ErrCode("unauthorized"));
    }
    let (plan, digest) = reviewed_plan(a, &request, &actor, recipient.role)?;
    let expires = s.db.approve(&actor, id, &c.sub, &digest, &plan, c.exp)?;
    Ok(Json(
        json!({"plan":plan,"sha256":digest,"expires_at":expires}),
    ))
}

fn authorized<'a>(
    v: &Value,
    a: &'a Application,
) -> Result<application_live_debugger::request::AuthorizedField<'a>> {
    if v.get("expected_target").is_some() || v.get("condition").is_some() {
        return Err(ErrCode("invalid_request"));
    }
    let data = serde_json::to_vec(v).map_err(|_| ErrCode("invalid_request"))?;
    application_live_debugger::request::authorize(&data, &a.fields).map_err(ErrCode)
}
async fn inspect(s: &App, c: &Claims, body: Payload, attach: bool) -> Result<Json<Value>> {
    let role = s.grant(c)?.role;
    if attach && role == Role::Viewer {
        return Err(ErrCode("unauthorized"));
    }
    let Json(v) = body.map_err(|_| ErrCode("invalid_request"))?;
    if v.get("expected_target").is_some() || v.get("condition").is_some() {
        return Err(ErrCode("invalid_request"));
    }
    let id = v["application_id"]
        .as_str()
        .ok_or(ErrCode("invalid_request"))?;
    let a = s.app(c, id)?;
    let approved = authorized(&v, a)?;
    s.verified(id, a)?;
    let _resolve_slot = if attach {
        None
    } else {
        Some(
            s.resolves
                .try_acquire()
                .map_err(|_| ErrCode("quota_exceeded"))?,
        )
    };
    check_agent(id, a).await?;
    s.grant(c)?;
    let mut input: Inspect =
        serde_json::from_value(v.clone()).map_err(|_| ErrCode("invalid_request"))?;
    input.expected_target = Some(application_live_debugger::request::ExpectedTarget {
        pid: a.pid,
        boot_id: a.boot_id.clone(),
        start_time_ticks: a.start_time_ticks,
        build_id: a.build_id.clone(),
        sha256: a.sha256.clone(),
    });
    if !attach {
        let mut resolved = call(Command::Resolve(input)).await?;
        s.grant(c)?;
        if role == Role::Viewer {
            resolved
                .as_object_mut()
                .ok_or(ErrCode("invalid_response"))?
                .remove("pc");
        }
        return Ok(Json(resolved));
    }
    let _guard = s.admission.lock().await;
    s.grant(c)?;
    let mut details = json!(approved.field);
    if let Some(reviewer) = &a.approval_reviewer {
        let (_, digest) = reviewed_plan(a, &approved, &c.sub, role)?;
        s.db.consume(&c.sub, id, reviewer, &digest)?;
        details["reviewer"] = json!(reviewer);
        details["plan_sha256"] = json!(digest);
    }
    let result = call(Command::Inspect(input)).await?;
    let sid = result["session_id"]
        .as_u64()
        .ok_or(ErrCode("invalid_response"))?;
    details["session_id"] = json!(sid);
    details["approver"] = json!(a.approver);
    details["policy_id"] = result["policy_id"].clone();
    details["approval_ref"] = result["approval_ref"].clone();
    details["target"] = a.identity(id);
    details["role"] = json!(role);
    details["max_events"] = json!(approved.max_events);
    details["duration_seconds"] = json!(approved.duration_seconds);
    if result["application_id"] != id || result["build_id"] != a.build_id {
        let _ = call(Command::Cancel(SessionId { session_id: sid })).await;
        return Err(ErrCode("build_mismatch"));
    }
    if let Err(e) = s.db.create(sid, &c.sub, id, &a.build_id, &result, &details) {
        let _ = call(Command::Cancel(SessionId { session_id: sid })).await;
        return Err(e);
    }
    Ok(Json(result))
}
async fn resolve(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    v: Payload,
) -> Result<Json<Value>> {
    inspect(&s, &c, v, false).await
}
async fn create(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    v: Payload,
) -> Result<Json<Value>> {
    tokio::spawn(async move { inspect(&s, &c, v, true).await })
        .await
        .map_err(|_| ErrCode("agent_failed"))?
}
async fn sessions(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
) -> Result<Json<Vec<Value>>> {
    let mut list = Vec::new();
    for (id, _) in s.db.ids(Some(&c.sub), false)? {
        match s.session(&c, id) {
            Ok(v) => list.push(v),
            Err(ErrCode("unauthorized" | "build_mismatch")) => (),
            Err(e) => return Err(e),
        }
    }
    Ok(Json(list))
}
async fn status(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<u64>,
) -> Result<Json<Value>> {
    Ok(Json(s.session(&c, id)?))
}
async fn refresh(s: &App, id: u64, old: &Value, stop: bool) -> Result<Value> {
    if old["probe_detached"] == true {
        return Ok(old.clone());
    }
    let sid = SessionId { session_id: id };
    let mut v = call(if stop {
        Command::Cancel(sid)
    } else {
        Command::Status(sid)
    })
    .await?;
    for k in [
        "session_id",
        "application_id",
        "build_id",
        "function",
        "location",
        "variable",
    ] {
        if v[k] != old[k] {
            return Err(ErrCode("invalid_response"));
        }
    }
    if !s.db.retained(id)? {
        v["events"] = json!([]);
        v["retention_expired"] = json!(true);
    }
    if s.db.update(id, &v)?
        && let Some(tx) = &s.exporter
    {
        let _ = tx.try_send(export::logs(&v));
    }
    Ok(v)
}
async fn cancel(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<u64>,
) -> Result<Json<Value>> {
    let _guard = s.admission.lock().await;
    if s.grant(&c)?.role == Role::Viewer {
        return Err(ErrCode("unauthorized"));
    }
    let old = s.session(&c, id)?;
    refresh(&s, id, &old, true).await.map(Json)
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    actor: Option<String>,
    target: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    before: Option<i64>,
    limit: Option<usize>,
}
async fn audit(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<Value>>> {
    let grant = s.grant(&c)?;
    if grant.role != Role::Admin {
        return Err(ErrCode("unauthorized"));
    }
    if q.before.is_some_and(|id| id < 1) || !(1..=1000).contains(&q.limit.unwrap_or(1000)) {
        return Err(ErrCode("invalid_request"));
    }
    let applications: Vec<_> = grant
        .applications
        .iter()
        .filter(|id| s.config.applications.contains_key(*id))
        .collect();
    let subjects: Vec<_> = s
        .config
        .actors
        .iter()
        .filter(|(_, actor)| {
            actor
                .applications
                .iter()
                .all(|id| applications.contains(&id))
        })
        .map(|(name, _)| name)
        .collect();
    Ok(Json(s.db.audit(
        &q,
        &json!(applications),
        &json!(subjects),
    )?))
}
async fn revoke(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(actor): Path<String>,
) -> Result<Json<Value>> {
    let _guard = s.admission.lock().await;
    if s.grant(&c)?.role != Role::Admin {
        return Err(ErrCode("unauthorized"));
    }
    let grant = s.config.actors.get(&actor).ok_or(ErrCode("unauthorized"))?;
    if !grant.applications.iter().all(|id| s.app(&c, id).is_ok()) {
        return Err(ErrCode("unauthorized"));
    }
    s.db.revoke(&actor, &c.sub)?;
    let mut pending = 0;
    for (id, _) in s.db.ids(Some(&actor), true)? {
        let (_, _, old) = s.db.owned(id, &actor)?;
        if !refresh(&s, id, &old, true)
            .await
            .is_ok_and(|v| v["probe_detached"] == true)
        {
            pending += 1
        }
    }
    Ok(Json(json!({"revoked":true,"detach_pending":pending})))
}
async fn monitor(s: App) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tick.tick().await;
        let Ok(ids) = s.db.ids(None, true) else {
            continue;
        };
        for (id, actor) in ids {
            let _guard = s.admission.lock().await;
            let Ok((_, _, old)) = s.db.owned(id, &actor) else {
                continue;
            };
            let stop =
                s.db.revoked(&actor).unwrap_or(true)
                    || !s.config.actors.get(&actor).is_some_and(|g| {
                        g.applications.iter().any(|a| old["application_id"] == *a)
                    });
            if let Err(ErrCode("unauthorized")) = refresh(&s, id, &old, stop).await {
                // Agent sessions have a short post-detach cache. After restart or
                // expiry the last snapshot is all we can substantiate.
                let mut lost = old;
                lost["status"] = json!("failed");
                lost["reason"] = json!("unavailable");
                let _ = s.db.update(id, &lost);
            }
        }
    }
}
fn router(s: App) -> Router {
    let api = spec::routes()
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .route_layer(middleware::from_fn_with_state(s.clone(), auth));
    Router::new()
        .nest("/api/v1", api)
        .route_service("/", ServeFile::new(s.config.dashboard.join("index.html")))
        .route_service(
            "/index.html",
            ServeFile::new(s.config.dashboard.join("index.html")),
        )
        .route_service("/app.js", ServeFile::new(s.config.dashboard.join("app.js")))
        .route_service(
            "/style.css",
            ServeFile::new(s.config.dashboard.join("style.css")),
        )
        .layer(middleware::map_response(|mut response: Response| async {
            response.headers_mut().insert("content-security-policy", HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
            response
        }))
        .with_state(s)
}
#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("run as an unprivileged service account".into());
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")?;
        for k in ["CapEff:", "CapPrm:", "CapAmb:"] {
            if !status.lines().any(|l| {
                l.strip_prefix(k)
                    .is_some_and(|v| u64::from_str_radix(v.trim(), 16) == Ok(0))
            }) {
                return Err("remove service capabilities".into());
            }
        }
    }
    unsafe {
        libc::umask(0o077);
    }
    let p = std::env::args_os()
        .nth(1)
        .ok_or("usage: ald-control-plane CONFIG.json")?;
    let c: Config = serde_json::from_slice(&std::fs::read(p)?)?;
    let s = Service::new(c).map_err(|e| e.0)?;
    let addr = std::env::var("ALD_HTTP_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse::<std::net::SocketAddr>()?;
    if !addr.ip().is_loopback() {
        return Err("bind to loopback behind a TLS reverse proxy".into());
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let retention = s.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _ = retention.db.prune(
                retention.config.snapshot_seconds,
                retention.config.audit_seconds,
            );
        }
    });
    tokio::spawn(monitor(s.clone()));
    axum::serve(stream::WriteLimited(listener), router(s)).await?;
    Ok(())
}
