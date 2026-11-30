//! One length-prefixed, versioned request per Unix socket connection.
use crate::request::Inspect;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionId {
    pub session_id: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "operation",
    content = "arguments",
    rename_all = "snake_case"
)]
pub enum Command {
    Register { application_id: String },
    Resolve(Inspect),
    Inspect(Inspect),
    Status(SessionId),
    Cancel(SessionId),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub command: Command,
}

#[derive(Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "status",
    content = "result",
    rename_all = "snake_case"
)]
pub enum Response {
    Ok(Value),
    Error(String),
}

pub async fn read_frame<T: DeserializeOwned>(
    socket: &mut UnixStream,
    limit: usize,
) -> Result<T, &'static str> {
    let len = socket.read_u32().await.map_err(|_| "connection_closed")? as usize;
    if len == 0 || len > limit {
        return Err("invalid_frame");
    }
    let mut bytes = vec![0; len];
    socket
        .read_exact(&mut bytes)
        .await
        .map_err(|_| "connection_closed")?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid_request")
}

pub async fn write_frame<T: Serialize>(
    socket: &mut UnixStream,
    value: &T,
    limit: usize,
) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(value).map_err(|_| "invalid_frame")?;
    if bytes.len() > limit {
        return Err("invalid_frame");
    }
    socket
        .write_u32(bytes.len() as u32)
        .await
        .map_err(|_| "connection_closed")?;
    socket
        .write_all(&bytes)
        .await
        .map_err(|_| "connection_closed")
}

pub async fn call(command: Command) -> Result<Value, String> {
    let path = std::env::var_os("ALD_SOCKET").unwrap_or_else(|| "/run/ald/agent.sock".into());
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut socket = UnixStream::connect(path)
            .await
            .map_err(|_| "agent_unavailable")?;
        write_frame(
            &mut socket,
            &Request {
                version: 1,
                command,
            },
            8192,
        )
        .await?;
        match read_frame(&mut socket, 512 * 1024).await? {
            Response::Ok(value) => Ok(value),
            Response::Error(reason) => Err(reason),
        }
    })
    .await
    .map_err(|_| "agent_timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn versioned_frames_reject_truncation_and_unbounded_lengths() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let request = Request {
            version: 1,
            command: Command::Status(SessionId { session_id: 42 }),
        };
        write_frame(&mut client, &request, 8192).await.unwrap();
        let wire: Value = read_frame(&mut server, 8192).await.unwrap();
        assert_eq!(
            wire,
            json!({"version":1,"command":{"operation":"status","arguments":{"session_id":42}}})
        );
        client.write_u32(u32::MAX).await.unwrap();
        assert_eq!(
            read_frame::<Value>(&mut server, 8192).await,
            Err("invalid_frame")
        );
        client.write_u32(100).await.unwrap();
        drop(client);
        assert_eq!(
            read_frame::<Value>(&mut server, 8192).await,
            Err("connection_closed")
        );
    }
}
