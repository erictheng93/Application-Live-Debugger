use super::*;
use axum::{
    http::HeaderMap,
    response::sse::{Event, KeepAlive, Sse},
};
use std::convert::Infallible;

// Enforce the deadline on socket writes even if HTTP backpressure stops polling
// the response body. Dropping that connection also releases its SSE permits.
pub(super) struct WriteLimited(pub tokio::net::TcpListener);
impl axum::serve::Listener for WriteLimited {
    type Io = std::pin::Pin<Box<tokio_io_timeout::TimeoutStream<tokio::net::TcpStream>>>;
    type Addr = std::net::SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (socket, addr) = axum::serve::Listener::accept(&mut self.0).await;
        let mut io = Box::pin(tokio_io_timeout::TimeoutStream::new(socket));
        io.as_mut()
            .set_write_timeout_pinned(Some(Duration::from_secs(10)));
        (io, addr)
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

// Sequence numbers 1..N identify the retained capture array. The terminal
// dropped count and final status follow it, and remain stable across reconnects.
fn next(snapshot: &Value, cursor: u64) -> Result<Option<(u64, &'static str, Value)>> {
    let events = snapshot["events"]
        .as_array()
        .ok_or(ErrCode("invalid_response"))?;
    let count = events.len() as u64;
    if cursor < count {
        return Ok(Some((
            cursor + 1,
            "capture",
            events[cursor as usize].clone(),
        )));
    }
    if snapshot["probe_detached"] != true && snapshot["status"] != "failed" {
        return Ok(None);
    }
    let drops = snapshot["dropped"].as_u64().unwrap_or(0);
    if cursor == count && drops > 0 {
        return Ok(Some((cursor + 1, "gap", json!({"dropped":drops}))));
    }
    if cursor == count + u64::from(drops > 0) {
        let mut v = snapshot.clone();
        v.as_object_mut()
            .ok_or(ErrCode("invalid_response"))?
            .remove("events");
        return Ok(Some((cursor + 1, "status", v)));
    }
    Ok(None)
}
pub(super) async fn events(
    State(s): State<App>,
    Extension(c): Extension<Claims>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<Response> {
    let snapshot = s.session(&c, id)?;
    if snapshot["retention_expired"] == true {
        return Err(ErrCode("unavailable"));
    }
    let cursor = headers
        .get("last-event-id")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(ErrCode("invalid_request"))
        })
        .transpose()?
        .unwrap_or(0);
    let n = snapshot["events"].as_array().map_or(0, Vec::len) as u64;
    let terminal = snapshot["probe_detached"] == true || snapshot["status"] == "failed";
    if cursor
        > n + if terminal {
            1 + u64::from(snapshot["dropped"].as_u64().unwrap_or(0) > 0)
        } else {
            0
        }
    {
        return Err(ErrCode("invalid_request"));
    }
    let slot = s
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| ErrCode("quota_exceeded"))?;
    let actor_slot = s
        .actor_streams
        .get(&c.sub)
        .ok_or(ErrCode("unauthorized"))?
        .clone()
        .try_acquire_owned()
        .map_err(|_| ErrCode("quota_exceeded"))?;
    let slot = (slot, actor_slot);
    let stream =
        futures_util::stream::unfold(Some((s, c, cursor, slot)), move |state| async move {
            let (s, c, cursor, slot) = state?;
            loop {
                let snapshot = s.session(&c, id).ok()?;
                if snapshot["retention_expired"] == true {
                    let gap = Event::default()
                        .event("gap")
                        .id((cursor + 1).to_string())
                        .data(r#"{"reason":"retention_expired","dropped":null}"#);
                    return Some((Ok::<_, Infallible>(gap), None));
                }
                if let Some((seq, kind, data)) = next(&snapshot, cursor).ok()? {
                    let e = Event::default()
                        .event(kind)
                        .id(seq.to_string())
                        .json_data(data)
                        .ok()?;
                    return Some((Ok::<_, Infallible>(e), Some((s, c, seq, slot))));
                }
                if snapshot["probe_detached"] == true || snapshot["status"] == "failed" {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stalled_socket_writes_release_connection() {
        use axum::serve::Listener;
        use tokio::io::AsyncWriteExt;

        let mut listener =
            WriteLimited(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let client = tokio::net::TcpSocket::new_v4().unwrap();
        client.set_recv_buffer_size(1024).unwrap();
        let _stalled_client = client
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut writer, _) = listener.accept().await;
        assert_eq!(writer.write_timeout(), Some(Duration::from_secs(10)));
        writer
            .as_mut()
            .set_write_timeout_pinned(Some(Duration::from_millis(50)));
        let err = tokio::time::timeout(Duration::from_secs(4), async {
            let chunk = vec![0; 64 * 1024];
            loop {
                if let Err(e) = writer.write_all(&chunk).await {
                    break e;
                }
            }
        })
        .await
        .expect("socket write deadline");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
    #[test]
    fn resume_emits_terminal_gap_once() {
        let v = json!({"events":[{"result":{"status":"read_failed"}}],"probe_detached":true,"status":"expired","dropped":7});
        assert_eq!(next(&v, 0).unwrap().unwrap().1, "capture");
        assert_eq!(next(&v, 1).unwrap().unwrap().2, json!({"dropped":7}));
        assert_eq!(next(&v, 2).unwrap().unwrap().1, "status");
        assert!(next(&v, 3).unwrap().is_none());
    }
}
