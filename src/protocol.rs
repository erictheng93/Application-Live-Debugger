//! One length-prefixed, versioned request per Unix socket connection.
use crate::request::Inspect;

/// Wire version of [`Request`] and [`Reply`]. Either side rejects any other value.
pub const VERSION: u8 = 1;

/// Session `status` values (PRD §9.1). `requested` and `validated` are admission
/// stages: admission is synchronous, so they appear only in the audit trail
/// (`attach` records with `stage`), never in a session snapshot.
pub const SESSION_STATES: &[&str] = &[
    "active",
    "stopping",
    "completed",
    "failed",
    "cancelled",
    "expired",
];

/// The only codes a client can receive, as an error or as a session `reason`.
/// The first thirteen are PRD §9.1; the rest add information the PRD list lacks.
/// Internal causes are kept verbatim in the audit trail and reach clients as
/// `agent_failed` (see [`wire_code`]).
pub const ERROR_CODES: &[&str] = &[
    // PRD §9.1
    "unauthorized",
    "build_mismatch",
    "target_exited",
    "ambiguous_symbol",
    "no_debug_info",
    "unsupported_debug_format",
    "optimized_out",
    "unsupported_location",
    "unsupported_type",
    "read_failed",
    "quota_exceeded",
    "no_hits",
    "redacted",
    // Session stop reasons (completed / expired / cancelled).
    "ttl",
    "event_budget",
    "ring_pressure",
    "cancelled",
    // Request and admission.
    "invalid_request",
    "version_mismatch",
    "unregistered_target",
    "emergency_disabled",
    "performance_limit",
    "audit_failed",
    // Target identity changed (exec, credentials) or could not be read.
    "target_changed",
    "target_unavailable",
    // Resolver outcomes beyond §9.1 (FR-103..FR-105, SEC-07).
    "unavailable",
    "ambiguous_location",
    "unsupported_tail_call",
    "unsupported_return_flow",
    "invalid_pc",
    "malformed_elf",
    "malformed_dwarf",
    "invalid_build_evidence",
    "resolver_limit",
    "pointer_cycle",
    "path_too_deep",
    // The sandboxed resolver worker could not run or returned an invalid reply (SEC-07).
    "resolver_unavailable",
    "invalid_response",
    // Probe output failed validation; the session stops rather than report it.
    "invalid_event",
    // Detach not confirmed: `probe_detached` stays false.
    "detach_failed",
    "detach_pending",
    // Any other agent-internal failure.
    "agent_failed",
    // Produced by the client library, never by the agent.
    "agent_unavailable",
    "agent_timeout",
    "connection_closed",
    "invalid_frame",
];

/// Map an internal code to the documented client contract.
pub fn wire_code(code: &str) -> &'static str {
    ERROR_CODES
        .iter()
        .find(|c| **c == code)
        .copied()
        .unwrap_or("agent_failed")
}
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
    ListApprovedFields,
    Register { application_id: String },
    Builtin(crate::builtin::Activation),
    Resolve(Inspect),
    Inspect(Inspect),
    Status(SessionId),
    Cancel(SessionId),
}

impl Command {
    pub fn reply_limit(&self) -> usize {
        match self {
            // The policy can contain up to 1 MiB of grants across applications.
            Self::ListApprovedFields => 1024 * 1024 + 8192,
            _ => 512 * 1024,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub command: Command,
}

impl Request {
    pub fn new(command: Command) -> Self {
        Self {
            version: VERSION,
            command,
        }
    }
    /// Agent side: refuse a request from a client speaking another version.
    pub fn accept(self) -> Result<Command, &'static str> {
        if self.version != VERSION {
            return Err("version_mismatch");
        }
        Ok(self.command)
    }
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u8,
    pub response: Response,
}

impl Reply {
    pub fn new(response: Response) -> Self {
        Self {
            version: VERSION,
            response,
        }
    }
    /// Client side: refuse a reply from an agent speaking another version.
    pub fn accept(self) -> Result<Value, String> {
        if self.version != VERSION {
            return Err("version_mismatch".into());
        }
        match self.response {
            Response::Ok(value) => Ok(value),
            Response::Error(reason) => Err(reason),
        }
    }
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
        exchange(&mut socket, command).await
    })
    .await
    .map_err(|_| "agent_timeout")?
}

async fn exchange(socket: &mut UnixStream, command: Command) -> Result<Value, String> {
    let reply_limit = command.reply_limit();
    write_frame(socket, &Request::new(command), 8192).await?;
    read_frame::<Reply>(socket, reply_limit).await?.accept()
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

    #[tokio::test]
    async fn both_sides_reject_another_protocol_version() {
        let old = Request {
            version: 2,
            command: Command::Status(SessionId { session_id: 1 }),
        };
        assert!(matches!(old.accept(), Err("version_mismatch")));
        assert!(
            Request::new(Command::Status(SessionId { session_id: 1 }))
                .accept()
                .is_ok()
        );

        let (mut client, mut server) = UnixStream::pair().unwrap();
        let agent = tokio::spawn(async move {
            let request: Request = read_frame(&mut server, 8192).await.unwrap();
            assert_eq!(request.version, VERSION);
            let reply = Reply {
                version: 2,
                response: Response::Ok(json!({"status": "active"})),
            };
            write_frame(&mut server, &reply, 8192).await.unwrap();
        });
        let result = exchange(&mut client, Command::Status(SessionId { session_id: 1 })).await;
        assert_eq!(result, Err("version_mismatch".into()));
        agent.await.unwrap();
        // A reply without a version field is a previous wire format and is refused too.
        let bare = serde_json::to_vec(&Response::Ok(json!({}))).unwrap();
        assert!(serde_json::from_slice::<Reply>(&bare).is_err());
    }

    #[test]
    fn client_codes_are_a_closed_documented_set() {
        let prd = [
            "unauthorized",
            "build_mismatch",
            "target_exited",
            "ambiguous_symbol",
            "no_debug_info",
            "unsupported_debug_format",
            "optimized_out",
            "unsupported_location",
            "unsupported_type",
            "read_failed",
            "quota_exceeded",
            "no_hits",
            "redacted",
        ];
        assert_eq!(&ERROR_CODES[..prd.len()], prd);
        assert_eq!(ERROR_CODES.len(), 46);
        let unique: std::collections::HashSet<_> = ERROR_CODES.iter().collect();
        assert_eq!(unique.len(), ERROR_CODES.len());
        // A crashed or misbehaving resolver is distinguishable from an agent failure.
        for code in ["resolver_unavailable", "invalid_response"] {
            assert_eq!(wire_code(code), code);
        }
        assert_eq!(
            SESSION_STATES,
            [
                "active",
                "stopping",
                "completed",
                "failed",
                "cancelled",
                "expired"
            ]
        );
        for internal in [
            "worker_failed",
            "map_failed",
            "poll_failed",
            "protection_unavailable",
        ] {
            assert_eq!(wire_code(internal), "agent_failed");
        }
        assert_eq!(wire_code("target_exited"), "target_exited");
    }
}
