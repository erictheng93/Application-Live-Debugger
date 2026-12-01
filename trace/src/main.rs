//! Instrumented Phase 2 acceptance application. All externally visible events have
//! a closed metadata schema. The request ID is a synthetic fixture sequence.
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Serialize;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    future::Future,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Serialize)]
struct Event {
    request_id: Option<u32>,
    span_id: u64,
    operation: &'static str,
    phase: &'static str,
    elapsed_us: u64,
    http_status: Option<u16>,
    query_fingerprint: Option<&'static str>,
}

#[derive(Clone, Copy)]
#[repr(u32)]
enum Statement {
    Length = 1,
    OctetLength = 2,
}

impl Statement {
    fn template(self) -> (&'static str, &'static str) {
        match self {
            Self::Length => (
                "SELECT pg_sleep($1), length($2::text)",
                "pg_sleep_length_v1",
            ),
            Self::OctetLength => (
                "SELECT pg_sleep($1), octet_length($2::text)",
                "pg_sleep_octet_length_v1",
            ),
        }
    }
}
// Store the last assigned ID; exhaustion stays permanent for this process.
static LAST_REQUEST: AtomicU32 = AtomicU32::new(0);
fn allocate_request(last: &AtomicU32) -> Option<u32> {
    last.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        .ok()
        .map(|v| v + 1)
}
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct App {
    db: PgPool,
    database_worker: tokio::runtime::Handle,
    events: Option<mpsc::SyncSender<Event>>,
    dropped: Arc<AtomicU64>,
    active: Arc<AtomicU64>,
    peak: Arc<AtomicU64>,
    batch: Option<Arc<tokio::sync::Barrier>>,
    proof: Option<Arc<Mutex<Vec<MarkerWindow>>>>,
}

mod markers;
use markers::{ald_future_terminal_v1, ald_future_v1, ald_http_v1, ald_sql_v1, ald_sync_v1};

#[derive(Serialize)]
struct MarkerWindow {
    thread_id: u32,
    probe: &'static str,
    elapsed_us: u64,
    before_ns: u64,
    after_ns: u64,
}

fn monotonic_ns() -> u64 {
    // On Linux this has the same epoch and suspend semantics as bpf_ktime_get_ns.
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) },
        0
    );
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

struct Span {
    app: App,
    id: Option<u32>,
    span: u64,
    operation: &'static str,
    start: Instant,
    closed: bool,
    statement: Option<Statement>,
}
impl Span {
    fn new(app: &App, id: Option<u32>, operation: &'static str) -> Self {
        let span = Self {
            app: app.clone(),
            id,
            span: NEXT.fetch_add(1, Ordering::Relaxed),
            operation,
            start: Instant::now(),
            closed: false,
            statement: None,
        };
        span.emit("start", None);
        span
    }
    fn marker(&self, probe: &'static str, elapsed_us: u64, f: extern "C" fn(u64), word: u64) {
        let Some(proof) = &self.app.proof else {
            f(word);
            return;
        };
        #[cfg(target_os = "linux")]
        let thread_id = unsafe { libc::gettid() } as u32;
        #[cfg(not(target_os = "linux"))]
        let thread_id = 0; // Receipt windows are enabled only on Linux.
        let before_ns = monotonic_ns();
        f(word);
        let after_ns = monotonic_ns();
        // Receipt storage is per request, and the call itself is never locked.
        let mut windows = proof.lock().unwrap();
        if windows.len() <= 128 {
            windows.push(MarkerWindow {
                thread_id,
                probe,
                elapsed_us,
                before_ns,
                after_ns,
            });
        }
    }
    fn emit(&self, phase: &'static str, status: Option<u16>) {
        let elapsed_us = self.start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let prefix = u64::from(self.id.unwrap_or(0)) << 32;
        let us = elapsed_us.min(u32::MAX.into());
        match (self.operation, phase) {
            ("http", "end") => {
                let us = us.min(0x3fffff);
                self.marker(
                    "http",
                    us,
                    ald_http_v1,
                    prefix | u64::from(status.unwrap_or(0)) << 22 | us,
                );
            }
            ("sql", "end") => {
                if let Some(statement) = self.statement {
                    let us = us.min(0x3fffffff);
                    self.marker(
                        "sql",
                        us,
                        ald_sql_v1,
                        prefix | (statement as u64) << 30 | us,
                    );
                }
            }
            ("sync", "end") => self.marker("sync", us, ald_sync_v1, prefix | us),
            ("future", phase) => {
                let code = match phase {
                    "start" => 1,
                    "poll" => 2,
                    "ready" => 3,
                    "cancel" => 4,
                    _ => return,
                };
                let us = us.min(0x1fffffff);
                let word = prefix | code << 29 | us;
                self.marker("future", us, ald_future_v1, word);
                if code >= 3 {
                    self.marker("future_terminal", us, ald_future_terminal_v1, word);
                }
            }
            _ => {}
        }
        if let Some(sender) = &self.app.events {
            let event = Event {
                request_id: self.id,
                span_id: self.span,
                operation: self.operation,
                phase,
                elapsed_us,
                http_status: status,
                query_fingerprint: self.statement.map(|s| s.template().1),
            };
            if sender.try_send(event).is_err() {
                self.app.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    fn finish(&mut self, phase: &'static str, status: Option<u16>) {
        self.emit(phase, status);
        self.closed = true;
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if !self.closed {
            self.emit("cancel", None);
        }
    }
}

struct Observed<F> {
    inner: Pin<Box<F>>,
    span: Span,
}
impl<F: Future> Future for Observed<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.span.emit("poll", None);
        let value = self.inner.as_mut().poll(cx);
        if value.is_ready() {
            self.span.finish("ready", None);
        }
        value
    }
}

async fn request(
    State(mut app): State<App>,
    Path((sequence, mode)): Path<(u32, String)>,
    headers: HeaderMap,
) -> (StatusCode, axum::Json<serde_json::Value>) {
    if sequence == 0
        || !matches!(
            mode.as_str(),
            "ok" | "slow" | "sync_slow" | "error" | "cancel" | "unknown"
        )
    {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!([])));
    }
    struct Active<'a>(&'a AtomicU64);
    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let count = app.active.fetch_add(1, Ordering::Relaxed) + 1;
    let _active = Active(&app.active);
    app.peak.fetch_max(count, Ordering::Relaxed);
    if headers.get("x-ald-batch").is_some_and(|v| v == "1")
        && let Some(barrier) = &app.batch
    {
        barrier.wait().await;
    }
    let Some(context) = allocate_request(&LAST_REQUEST) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!([])),
        );
    };
    if cfg!(target_os = "linux")
        && app.batch.is_some()
        && headers.get("x-ald-proof").is_some_and(|v| v == "1")
    {
        app.proof = Some(Default::default());
    }
    let id = (mode != "unknown").then_some(context);
    let mut http = Span::new(&app, id, "http");
    let mut sync = Span::new(&app, id, "sync");
    if mode == "sync_slow" {
        std::thread::sleep(Duration::from_millis(8));
    }
    let mut hash = sequence;
    for _ in 0..50_000 {
        hash = std::hint::black_box(hash.wrapping_mul(1664525).wrapping_add(1013904223));
    }
    std::hint::black_box(hash);
    sync.finish("end", None);
    let db = app.clone();
    let cancel = mode == "cancel";
    let slow = mode == "slow";
    let span = Span::new(&app, id, "future");
    let future_id = span.span;
    let (started, waiting) = tokio::sync::oneshot::channel();
    let task = app.database_worker.spawn(Observed {
        span,
        inner: Box::pin(async move {
            let mut sql = Span::new(&db, id, "sql");
            let _ = started.send(sql.span);
            if cancel {
                std::future::pending::<()>().await;
            }
            let statement = if sequence.is_multiple_of(2) {
                Statement::OctetLength
            } else {
                Statement::Length
            };
            let result = sqlx::query(statement.template().0)
                .bind(if slow { 0.075_f64 } else { 0.0 })
                .bind("phase2-private-sql-canary")
                .execute(&db.db)
                .await;
            sql.statement = result.is_ok().then_some(statement);
            sql.finish("end", None);
            result.is_ok()
        }),
    });
    // Dropping the HTTP handler must also cancel its database work.
    struct CancelOnDrop(tokio::task::AbortHandle);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _cancel_on_drop = CancelOnDrop(task.abort_handle());
    let sql_id = waiting.await.unwrap_or(0);
    let status = if cancel {
        task.abort();
        let _ = task.await;
        StatusCode::REQUEST_TIMEOUT
    } else if !task.await.unwrap_or(false) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if mode == "error" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    http.finish("end", Some(status.as_u16()));
    let ids = [u64::from(context), http.span, sync.span, future_id, sql_id];
    let receipt = if let Some(proof) = &app.proof {
        let windows = proof.lock().unwrap();
        if windows.len() > 128 {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!([])),
            );
        }
        serde_json::json!({ "ids": ids, "marker_windows": *windows })
    } else {
        serde_json::json!(ids)
    };
    (status, axum::Json(receipt))
}

#[cfg(feature = "tls")]
struct TlsListener(tokio::net::TcpListener, tokio_rustls::TlsAcceptor);
#[cfg(feature = "tls")]
impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (socket, peer) = axum::serve::Listener::accept(&mut self.0).await;
            if let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(2), self.1.accept(socket)).await
            {
                return (tls, peer);
            }
        }
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let worker = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let db = PgPoolOptions::new()
            .max_connections(32)
            .acquire_timeout(Duration::from_secs(10))
            .connect(&std::env::var("DATABASE_URL")?)
            .await?;
        let dropped = Arc::new(AtomicU64::new(0));
        let events = if let Ok(path) = std::env::var("ALD_TRACE_FILE") {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            let (send, recv) = mpsc::sync_channel::<Event>(4096);
            let losses = dropped.clone();
            std::thread::spawn(move || -> io::Result<()> {
                let mut remaining = 32 * 1024 * 1024;
                let mut output = io::BufWriter::new(file);
                while let Ok(event) = recv.recv() {
                    let mut bytes = serde_json::to_vec(&event)?;
                    bytes.push(b'\n');
                    if bytes.len() > remaining
                        || output
                            .write_all(&bytes)
                            .and_then(|_| output.flush())
                            .is_err()
                    {
                        losses.fetch_add(1, Ordering::Relaxed);
                        remaining = 0;
                    } else {
                        remaining -= bytes.len();
                    }
                }
                Ok(())
            });
            Some(send)
        } else {
            None
        };
        let app = App {
            db,
            events,
            database_worker: worker.handle().clone(),
            dropped,
            active: Default::default(),
            peak: Default::default(),
            proof: None,
            batch: match std::env::var("ALD_BATCH_SIZE").ok() {
                Some(value) => {
                    let n: usize = value.parse()?;
                    if !(1..=1000).contains(&n) {
                        return Err("invalid ALD_BATCH_SIZE".into());
                    }
                    Some(Arc::new(tokio::sync::Barrier::new(n)))
                }
                None => None,
            },
        };
        let peak = app.peak.clone();
        let counter = app.dropped.clone();
        let router = Router::new()
            .route("/request/{sequence}/{mode}", get(request))
            .route(
                "/drops",
                get(move || async move { counter.load(Ordering::Relaxed).to_string() }),
            )
            .route(
                "/peak",
                get(move || async move { peak.load(Ordering::Relaxed).to_string() }),
            )
            .with_state(app);
        let listener = tokio::net::TcpListener::bind((
            "127.0.0.1",
            std::env::var("PORT").unwrap_or("0".into()).parse::<u16>()?,
        ))
        .await?;
        println!("{}", listener.local_addr()?);
        #[cfg(feature = "tls")]
        if let Ok(cert) = std::env::var("ALD_TLS_CERT") {
            use tokio_rustls::rustls::{
                ServerConfig,
                pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
            };
            let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(std::env::var("ALD_TLS_KEY")?)?;
            let mut tls = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)?;
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            axum::serve(TlsListener(listener, Arc::new(tls).into()), router).await?;
            return Ok(());
        }
        if std::env::var_os("ALD_TLS_CERT").is_some() {
            return Err("TLS support is required".into());
        }
        axum::serve(listener, router).await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_do_not_wrap_or_depend_on_capture_sessions() {
        let last = AtomicU32::new(0x00ff_ffff);
        assert_eq!(allocate_request(&last), Some(0x0100_0000));
        last.store(u32::MAX - 1, Ordering::Relaxed);
        assert_eq!(allocate_request(&last), Some(u32::MAX));
        assert_eq!(allocate_request(&last), None);
        assert_eq!(allocate_request(&last), None);
    }
}
