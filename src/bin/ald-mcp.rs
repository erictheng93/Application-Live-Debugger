//! Unprivileged MCP transport for the local diagnostic agent.
use application_live_debugger::{
    protocol::{Command, SessionId, call},
    request::Inspect,
};
use rmcp::{
    ErrorData, ServiceExt, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};

#[derive(Clone)]
struct Debugger;

// Agent refusals are tool results the model can act on, not JSON-RPC faults.
async fn invoke(command: Command) -> Result<CallToolResult, ErrorData> {
    Ok(match call(command).await {
        Ok(value) => CallToolResult::structured(value),
        Err(code) => CallToolResult::structured_error(serde_json::json!({
            "status": "error",
            "error": code,
        })),
    })
}

#[tool_router]
impl Debugger {
    #[tool(
        description = "List this actor's policy-approved applications and fields.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_approved_fields(&self) -> Result<CallToolResult, ErrorData> {
        invoke(Command::ListApprovedFields).await
    }

    #[tool(
        description = "Resolve an approved variable and validate its optional condition on a registered target without attaching a probe.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn resolve_variable(
        &self,
        Parameters(request): Parameters<Inspect>,
    ) -> Result<CallToolResult, ErrorData> {
        invoke(Command::Resolve(request)).await
    }

    // Read-only diagnosis, but attaching a probe is an authorized side effect (PRD §4.2).
    #[tool(
        description = "Attach a time-limited diagnostic probe to an approved application field, optionally comparing that field before sampling. Returns a session ID.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn inspect_variable(
        &self,
        Parameters(request): Parameters<Inspect>,
    ) -> Result<CallToolResult, ErrorData> {
        invoke(Command::Inspect(request)).await
    }
    #[tool(
        description = "Read the session state, condition, sanitized events, unmatched and drop counts.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn session_status(
        &self,
        Parameters(request): Parameters<SessionId>,
    ) -> Result<CallToolResult, ErrorData> {
        invoke(Command::Status(request)).await
    }
    #[tool(
        description = "Cancel the diagnostic session and detach its probe.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cancel_session(
        &self,
        Parameters(request): Parameters<SessionId>,
    ) -> Result<CallToolResult, ErrorData> {
        invoke(Command::Cancel(request)).await
    }
}

#[rmcp::tool_handler]
impl rmcp::ServerHandler for Debugger {
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
        // The SDK's argument errors include the offending token. Strip it at this data boundary.
        let args = request.arguments.clone().unwrap_or_default();
        let valid = match request.name.as_ref() {
            "list_approved_fields" => args.is_empty(),
            "resolve_variable" | "inspect_variable" => {
                serde_json::from_value::<Inspect>(args.into()).is_ok()
            }
            "session_status" | "cancel_session" => {
                serde_json::from_value::<SessionId>(args.into()).is_ok()
            }
            _ => false,
        };
        if !valid {
            return Err(ErrorData::invalid_params("invalid_request", None));
        }
        Self::tool_router()
            .call(rmcp::handler::server::tool::ToolCallContext::new(
                self, request, context,
            ))
            .await
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    Debugger
        .serve(rmcp::transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_advertise_limits_and_side_effects() {
        let tools: std::collections::HashMap<_, _> = Debugger::tool_router()
            .list_all()
            .into_iter()
            .map(|t| (t.name.to_string(), t))
            .collect();
        assert_eq!(tools.len(), 5);
        let inspect = &tools["inspect_variable"];
        let props = &inspect.input_schema["properties"];
        for tool in ["inspect_variable", "resolve_variable"] {
            assert!(tools[tool].input_schema["properties"]["condition"].is_object());
        }
        assert_eq!(props["duration_seconds"]["maximum"], 30);
        assert_eq!(props["max_events"]["maximum"], 100);
        let hints = |name: &str| {
            let a = tools[name].annotations.clone().unwrap();
            (a.read_only_hint, a.idempotent_hint)
        };
        assert_eq!(hints("inspect_variable"), (Some(false), Some(false)));
        assert_eq!(hints("list_approved_fields").0, Some(true));
        assert_eq!(hints("resolve_variable").0, Some(true));
        assert_eq!(hints("session_status").0, Some(true));
        assert_eq!(hints("cancel_session"), (Some(false), Some(true)));
    }

    #[tokio::test]
    async fn agent_errors_are_structured_tool_results() {
        // SAFETY: single-threaded test runtime; no other thread reads the environment.
        unsafe { std::env::set_var("ALD_SOCKET", "/nonexistent/ald.sock") };
        let result = invoke(Command::Status(SessionId { session_id: 1 }))
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.structured_content,
            Some(serde_json::json!({"status":"error","error":"agent_unavailable"}))
        );
    }
}
