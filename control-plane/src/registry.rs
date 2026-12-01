use super::*;
use application_live_debugger::artifact::ArtifactId;
use axum::body::to_bytes;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path as FilePath,
    process::Stdio,
};
pub(super) fn digest(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
const MAX_SYMBOL: usize = 64 * 1024 * 1024;
fn bounded(path: &FilePath, max: usize) -> Result<Vec<u8>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ErrCode("unavailable"))?;
    let m = f.metadata().map_err(|_| ErrCode("unavailable"))?;
    if !m.is_file() || m.len() > max as u64 {
        return Err(ErrCode("resolver_limit"));
    }
    let mut b = Vec::with_capacity(m.len() as usize);
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| ErrCode("unavailable"))?;
    if b.len() > max {
        return Err(ErrCode("resolver_limit"));
    }
    Ok(b)
}
pub(super) async fn upload(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<String>,
    req: Request,
) -> Result<Json<Value>> {
    let a = s.app(&c, &id)?;
    if s.grant(&c)?.role != Role::Admin {
        return Err(ErrCode("unauthorized"));
    }
    if !cfg!(target_os = "linux") {
        return Err(ErrCode("resolver_unavailable"));
    }
    let _permit = s
        .uploads
        .try_acquire()
        .map_err(|_| ErrCode("quota_exceeded"))?;
    let bytes = tokio::time::timeout(
        Duration::from_secs(30),
        to_bytes(req.into_body(), MAX_SYMBOL),
    )
    .await
    .map_err(|_| ErrCode("agent_timeout"))?
    .map_err(|_| ErrCode("resolver_limit"))?;
    if hex::encode(Sha256::digest(&bytes)) != a.sha256 {
        return Err(ErrCode("build_mismatch"));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(&s.config.symbol_directory)
        .map_err(|_| ErrCode("unavailable"))?;
    tmp.write_all(&bytes).map_err(|_| ErrCode("unavailable"))?;
    let child = tokio::process::Command::new(&s.config.artifact_tool)
        .arg(tmp.path())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ErrCode("resolver_unavailable"))?;
    let out = tokio::time::timeout(Duration::from_secs(6), child.wait_with_output())
        .await
        .map_err(|_| ErrCode("resolver_limit"))?
        .map_err(|_| ErrCode("resolver_unavailable"))?;
    if !out.status.success() {
        return Err(ErrCode(
            match std::str::from_utf8(&out.stderr).unwrap_or("").trim() {
                "no_debug_info" => "no_debug_info",
                "resolver_unavailable" => "resolver_unavailable",
                _ => "malformed_elf",
            },
        ));
    }
    let result: ArtifactId =
        serde_json::from_slice(&out.stdout).map_err(|_| ErrCode("invalid_response"))?;
    if result.sha256 != a.sha256 || result.build_id != a.build_id {
        return Err(ErrCode("build_mismatch"));
    }
    let _guard = s.admission.lock().await;
    s.grant(&c)?;
    tmp.persist(s.config.symbol_directory.join(&a.sha256))
        .map_err(|_| ErrCode("unavailable"))?;
    s.db.register_symbols(&id, &a.sha256, &a.build_id, &a.source_revision, &c.sub)?;
    Ok(Json(
        json!({"registered":true,"build_id":a.build_id,"sha256":a.sha256,"source_revision":a.source_revision}),
    ))
}
pub(super) async fn source(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let a = s.app(&c, &id)?;
    s.verified(&id, a)?;
    let data = bounded(
        a.source.as_deref().ok_or(ErrCode("unavailable"))?,
        1024 * 1024,
    )?;
    let hash = hex::encode(Sha256::digest(&data));
    if a.source_sha256.as_deref() != Some(&hash) {
        return Err(ErrCode("build_mismatch"));
    }
    Ok(Json(
        json!({"source":std::str::from_utf8(&data).map_err(|_|ErrCode("invalid_response"))?,"sha256":hash,"source_revision":a.source_revision}),
    ))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    thread_id: i32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: Option<Execution>,
    request_id: Option<u32>,
    span_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    workload_tag: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    possibly_saturated: Option<bool>,
    operation: String,
    phase: String,
    elapsed_us: u64,
    http_status: Option<u16>,
    query_fingerprint: Option<String>,
}
fn parse<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|_| ErrCode("invalid_event"))
}
fn traces(bytes: &[u8], q: &TimelineQuery) -> Result<Vec<Value>> {
    let filter = match q.request_id.as_deref() {
        None => None,
        Some("unknown") => Some(None),
        Some(id) => Some(Some(
            id.parse::<u32>()
                .ok()
                .filter(|v| *v != 0)
                .ok_or(ErrCode("invalid_request"))?,
        )),
    };
    let limit = q.limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ErrCode("invalid_request"));
    }
    let mut matched = 0;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        return Err(ErrCode("invalid_event"));
    }
    let mut rows = Vec::new();
    for line in bytes.split_inclusive(|&x| x == b'\n') {
        let t: Trace = parse(line)?;
        let ok = match t.operation.as_str() {
            "sql" | "sync" | "http" => matches!(t.phase.as_str(), "start" | "end" | "cancel"),
            "future" => matches!(t.phase.as_str(), "start" | "poll" | "ready" | "cancel"),
            _ => false,
        };
        if !ok
            || t.span_id == 0
            || t.execution.as_ref().is_some_and(|e| e.thread_id <= 0)
            || t.request_id == Some(0)
            || t.workload_tag.is_some_and(|v| !(1..=251).contains(&v))
            || !matches!(
                (
                    t.operation.as_str(),
                    t.phase.as_str(),
                    t.query_fingerprint.as_deref()
                ),
                (
                    "sql",
                    _,
                    Some("pg_sleep_length_v1" | "pg_sleep_octet_length_v1")
                ) | ("sql", "start" | "cancel", None)
                    | ("http" | "sync" | "future", _, None)
            )
            || t.http_status.is_some() != (t.operation == "http" && t.phase == "end")
            || t.http_status.is_some_and(|v| !(100..=599).contains(&v))
        {
            return Err(ErrCode("invalid_event"));
        }
        if filter.is_none_or(|id| id == t.request_id) {
            if matched >= q.offset.unwrap_or(0) && rows.len() < limit {
                rows.push(json!(t));
            }
            matched += 1;
        }
    }
    Ok(rows)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TimelineQuery {
    application_id: String,
    request_id: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}
pub(super) async fn timeline(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Query(q): Query<TimelineQuery>,
) -> Result<Json<Vec<Value>>> {
    let a = s.app(&c, &q.application_id)?;
    let seal = a.timeline.clone().ok_or(ErrCode("unavailable"))?;
    if now()
        .checked_sub(seal.started_at)
        .is_none_or(|age| age >= s.config.snapshot_seconds as u64)
    {
        return Err(ErrCode("unavailable"));
    }
    let permit = s
        .timelines
        .clone()
        .try_acquire_owned()
        .map_err(|_| ErrCode("quota_exceeded"))?;
    check_agent(&q.application_id, a).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let data = bounded(&seal.path, 16 * 1024 * 1024)?;
        if hex::encode(Sha256::digest(&data)) != seal.sha256 {
            return Err(ErrCode("build_mismatch"));
        }
        traces(&data, &q)
    })
    .await
    .map_err(|_| ErrCode("unavailable"))?
    .map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn execution_is_optional_and_cannot_associate_an_unknown_request() {
        let q = TimelineQuery {
            application_id: "fixture".into(),
            request_id: Some("unknown".into()),
            offset: None,
            limit: None,
        };
        let mut row = json!({"request_id":null,"span_id":1,"operation":"sync","phase":"end",
            "elapsed_us":8,"http_status":null,"query_fingerprint":null});
        let read = |v: &Value, query: &TimelineQuery| traces(format!("{v}\n").as_bytes(), query);
        assert_eq!(read(&row, &q).unwrap(), vec![row.clone()]);
        row["execution"] = json!({"thread_id":53});
        assert_eq!(read(&row, &q).unwrap(), vec![row.clone()]);
        assert!(
            read(
                &row,
                &TimelineQuery {
                    request_id: Some("53".into()),
                    ..q
                }
            )
            .unwrap()
            .is_empty()
        );
        let all = TimelineQuery {
            application_id: "fixture".into(),
            request_id: None,
            offset: None,
            limit: None,
        };
        for invalid in [
            json!({"thread_id":0}),
            json!({"thread_id":2147483648u64}),
            json!({"thread_id":53,"value":"private"}),
        ] {
            row["execution"] = invalid;
            assert!(matches!(read(&row, &all), Err(ErrCode("invalid_event"))));
        }
    }
    #[test]
    fn rejects_unrecognized_trace_payloads() {
        let line=br#"{"request_id":null,"span_id":1,"operation":"sql","phase":"end","elapsed_us":1,"http_status":null,"query_fingerprint":"CANARY"}
"#;
        let q = TimelineQuery {
            application_id: String::new(),
            request_id: None,
            offset: None,
            limit: None,
        };
        assert!(matches!(traces(line, &q), Err(ErrCode("invalid_event"))));
        let valid = String::from_utf8(line.to_vec())
            .unwrap()
            .replace("CANARY", "pg_sleep_octet_length_v1");
        assert_eq!(traces(valid.as_bytes(), &q).unwrap().len(), 1);
        let both = [valid.as_bytes(), line.as_slice()].concat();
        assert!(matches!(
            traces(
                &both,
                &TimelineQuery {
                    limit: Some(1),
                    ..q
                }
            ),
            Err(ErrCode("invalid_event"))
        ));
    }
}
