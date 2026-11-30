//! Optional, lossy OTLP/HTTP log export to a local collector. Capture values,
//! field names, request text and target strings are outside this projection.
use super::*;
use axum::body::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use tokio::{net::TcpStream, sync::mpsc};

pub(super) fn start(addr: Option<SocketAddr>) -> Result<Option<mpsc::Sender<Value>>> {
    let Some(addr) = addr else { return Ok(None) };
    if !addr.ip().is_loopback() {
        return Err(ErrCode("invalid_request"));
    }
    let (tx, mut rx) = mpsc::channel::<Value>(32);
    tokio::spawn(async move {
        while let Some(log) = rx.recv().await {
            let _ = tokio::time::timeout(Duration::from_secs(2), send(addr, &log)).await;
        }
    });
    Ok(Some(tx))
}
async fn send(addr: SocketAddr, log: &Value) -> Option<()> {
    let io = TokioIo::new(TcpStream::connect(addr).await.ok()?);
    let (mut client, conn) = hyper::client::conn::http1::handshake(io).await.ok()?;
    let driver = tokio::spawn(conn);
    let request = axum::http::Request::post("/v1/logs")
        .header("Host", addr.to_string())
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(log).ok()?)))
        .ok()?;
    let result = client
        .send_request(request)
        .await
        .ok()
        .is_some_and(|r| r.status().is_success());
    driver.abort();
    result.then_some(())
}
pub(super) fn logs(snapshot: &Value) -> Value {
    let mut records = Vec::new();
    for event in snapshot["events"].as_array().into_iter().flatten() {
        let status = event["result"]["status"]
            .as_str()
            .filter(|v| {
                matches!(
                    *v,
                    "captured" | "redacted" | "truncated" | "read_failed" | "unmatched_return"
                )
            })
            .unwrap_or("unavailable");
        records.push(json!({"body":{"stringValue":status},
            "attributes":[{"key":"ald.session_id","value":{"intValue":snapshot["session_id"].as_u64().unwrap_or(0).to_string()}}]}));
    }
    json!({"resourceLogs":[{"scopeLogs":[{"scope":{"name":"application-live-debugger"},"logRecords":records}]}]})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exports_only_closed_statuses_and_numeric_ids() {
        let event = json!({"session_id":14,"events":[{"result":{"status":"captured","value":"SECRET-CANARY"}},{"result":{"status":"SECRET-CANARY"}}]});
        let output = logs(&event).to_string();
        assert!(!output.contains("SECRET-CANARY"));
        assert!(output.contains("captured"));
        assert!(output.contains("unavailable"));
    }
}
