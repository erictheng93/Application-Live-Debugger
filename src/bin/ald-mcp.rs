//! Unprivileged MCP transport for the local diagnostic agent.
use application_live_debugger::{
    protocol::{Command, SessionId, call},
    request::Inspect,
};
use rmcp::{ErrorData, ServiceExt, handler::server::wrapper::Parameters, tool, tool_router};

#[derive(Clone)]
struct Debugger;

async fn invoke(command: Command) -> Result<String, ErrorData> {
    call(command)
        .await
        .map(|v| v.to_string())
        .map_err(|reason| ErrorData::internal_error(reason, None))
}

#[tool_router]
impl Debugger {
    #[tool(
        description = "Attach a time-limited diagnostic probe to an approved application field. Returns a session ID."
    )]
    async fn inspect_variable(
        &self,
        Parameters(request): Parameters<Inspect>,
    ) -> Result<String, ErrorData> {
        invoke(Command::Inspect(request)).await
    }
    #[tool(description = "Read the session state, sanitized events and drop counts.")]
    async fn session_status(
        &self,
        Parameters(request): Parameters<SessionId>,
    ) -> Result<String, ErrorData> {
        invoke(Command::Status(request)).await
    }
    #[tool(description = "Cancel the diagnostic session and detach its probe.")]
    async fn cancel_session(
        &self,
        Parameters(request): Parameters<SessionId>,
    ) -> Result<String, ErrorData> {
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
        let args = serde_json::Value::Object(request.arguments.clone().unwrap_or_default());
        let valid = match request.name.as_ref() {
            "inspect_variable" => serde_json::from_value::<Inspect>(args).is_ok(),
            "session_status" | "cancel_session" => {
                serde_json::from_value::<SessionId>(args).is_ok()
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
