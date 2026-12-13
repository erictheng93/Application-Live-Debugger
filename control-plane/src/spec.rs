use super::*;
use axum::routing::MethodRouter;
// Routing and OpenAPI paths are generated from the same registrations.
macro_rules! endpoints {
    ($visit:ident) => {
        $visit!("/me", get, me);
        $visit!("/applications", get, applications);
        $visit!("/builds/{application_id}", get, build);
        $visit!("/symbols/{application_id}", post, registry::upload);
        $visit!("/source/{application_id}", get, registry::source);
        $visit!("/probes", get, probes);
        $visit!("/probes/resolve", post, resolve);
        $visit!("/approvals/{actor}", post, approve);
        $visit!("/sessions", post, create);
        $visit!("/sessions", get, sessions);
        $visit!("/sessions/{id}", get, status);
        $visit!("/sessions/{id}", delete, cancel);
        $visit!("/sessions/{id}/events", get, stream::events);
        $visit!("/timeline", get, registry::timeline);
        $visit!("/audit", get, audit);
        $visit!("/actors/{actor}", delete, revoke);
        $visit!("/openapi.json", get, openapi);
    };
}
pub(super) fn routes() -> Router<App> {
    let mut r = Router::new();
    macro_rules! register {
        ($path:literal,$method:ident,$handler:path) => {
            r = r.route($path, MethodRouter::new().$method($handler));
        };
    }
    endpoints!(register);
    r.fallback(|| async { ErrCode("invalid_request") })
        .method_not_allowed_fallback(|| async { ErrCode("invalid_request") })
}
fn response_schema(handler: &str) -> Value {
    let name = handler.rsplit("::").next().unwrap().trim();
    let required: &[&str] = match name {
        "approve" => {
            return json!({"type":"object","required":["plan","sha256","expires_at"],
            "properties":{"plan":{"type":"object"},"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},"expires_at":{"type":"integer"}}});
        }
        "probes" => &["adapter_version", "fixture", "requires", "probes"],
        "openapi" => &[
            "openapi",
            "info",
            "servers",
            "paths",
            "components",
            "security",
        ],
        "me" => &["actor", "role"],
        "applications" => &[
            "application_id",
            "pid",
            "start_time_ticks",
            "boot_id",
            "build_id",
            "sha256",
        ],
        "build" => &[
            "application_id",
            "pid",
            "start_time_ticks",
            "boot_id",
            "build_id",
            "sha256",
            "fields",
            "source_revision",
            "source_sha256",
        ],
        "upload" => &["registered", "build_id", "sha256", "source_revision"],
        "source" => &["source", "sha256", "source_revision"],
        "resolve" => &["status", "type", "location"],
        "create" | "sessions" | "status" | "cancel" => &[
            "session_id",
            "application_id",
            "build_id",
            "function",
            "variable",
            "location",
            "status",
            "reason",
            "events",
            "captured",
            "dropped",
            "probe_detached",
        ],
        "timeline" => &[
            "request_id",
            "span_id",
            "operation",
            "phase",
            "elapsed_us",
            "http_status",
            "query_fingerprint",
        ],
        "audit" => &["id", "at", "actor", "target", "action", "details"],
        "revoke" => &["revoked", "detach_pending"],
        _ => return json!({"type":"object"}),
    };
    let mut properties = json!({});
    for k in required {
        properties[*k] = match *k {
            "requires" => json!({"type":"array","items":{"type":"string"}}),
            "probes" => {
                json!({"type":"array","items":{"type":"object","required":["probe","symbol","variable","type","location"]}})
            }
            "location" | "details" | "fixture" | "info" | "paths" | "components" => {
                json!({"type":"object"})
            }
            "events" => {
                json!({"type":"array","items":{"$ref":"#/components/schemas/CaptureEvent"}})
            }
            "fields" | "servers" | "security" => {
                json!({"type":"array","items":{"type":"object"}})
            }
            "adapter_version" | "pid" | "start_time_ticks" | "session_id" | "captured"
            | "dropped" | "span_id" | "elapsed_us" | "id" | "at" | "detach_pending" => {
                json!({"type":"integer","minimum":0})
            }
            "registered" | "probe_detached" | "revoked" => json!({"type":"boolean"}),
            "request_id" | "http_status" => json!({"type":["integer","null"]}),
            "source_sha256" | "query_fingerprint" | "reason" => json!({"type":["string","null"]}),
            _ => json!({"type":"string"}),
        }
    }
    match name {
        "resolve" => {
            properties["pc"] = json!({"type":"integer","minimum":0,"description":"Available to operators and administrators."})
        }
        "timeline" => {
            properties["execution"] = json!({"$ref":"#/components/schemas/Execution"});
            properties["request_id"]["description"] =
                json!("Application-supplied request identity. Null denotes unknown context.");
            properties["workload_tag"] = json!({"type":"integer","minimum":1,"maximum":251});
            properties["possibly_saturated"] = json!({"type":"boolean"});
            properties["query_fingerprint"]["enum"] =
                json!([null, "pg_sleep_length_v1", "pg_sleep_octet_length_v1"]);
        }
        _ => {}
    }
    let item = json!({"type":"object","required":required,"properties":properties});
    if matches!(name, "applications" | "sessions" | "timeline" | "audit") {
        json!({"type":"array","items":item})
    } else {
        item
    }
}
fn operation(path: &str, method: &str, handler: &str) -> Value {
    let mut op = json!({"operationId":handler.rsplit("::").next().unwrap().trim(),"responses":{
        "200":{"description":"Success","content":{"application/json":{"schema":response_schema(handler)}}},
        "default":{"description":"Protocol error","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}}}});
    let mut params = Vec::new();
    for segment in path.split('/') {
        if let Some(name) = segment.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
            params.push(json!({"name":name,"in":"path","required":true,"schema":{"type":if name=="id"{"integer"}else{"string"}}}));
        }
    }
    let query: &[(&str, &str)] = match path {
        "/timeline" => &[
            ("application_id", "string"),
            ("request_id", "string"),
            ("offset", "integer"),
            ("limit", "integer"),
        ],
        "/audit" => &[
            ("actor", "string"),
            ("target", "string"),
            ("since", "integer"),
            ("until", "integer"),
            ("before", "integer"),
            ("limit", "integer"),
        ],
        _ => &[],
    };
    for (name, ty) in query {
        let schema = match *name {
            "limit" => {
                json!({"type":"integer","minimum":1,"maximum":1000,"default":if path=="/audit"{1000}else{100}})
            }
            "before" => {
                json!({"type":"integer","minimum":1,"description":"Exclusive audit row ID from the previous page."})
            }
            "offset" => json!({"type":"integer","minimum":0}),
            _ => json!({"type":ty}),
        };
        params.push(
            json!({"name":name,"in":"query","required":*name=="application_id","schema":schema}),
        );
    }
    if path.ends_with("/events") {
        params.push(
            json!({"name":"Last-Event-ID","in":"header","schema":{"type":"integer","minimum":0}}),
        );
        op["responses"]["200"]["description"] = json!(
            "Ordered SSE frames. Each capture frame carries a CaptureEvent. Optional execution.thread_id describes the thread running that event. Request identity comes only from the application request_id. Terminal gap and status frames follow captures."
        );
        op["responses"]["200"]["content"] =
            json!({"text/event-stream":{"schema":{"type":"string"}}});
    }
    if !params.is_empty() {
        op["parameters"] = json!(params)
    }
    if method == "post" {
        let content = if path.starts_with("/symbols") {
            json!({"application/octet-stream":{"schema":{"type":"string","format":"binary"}}})
        } else {
            json!({"application/json":{"schema":{"$ref":"#/components/schemas/Inspect"}}})
        };
        op["requestBody"] = json!({"required":true,"content":content});
    }
    op
}
fn document() -> Value {
    let mut paths = json!({});
    macro_rules! describe {
        ($path:literal,$method:ident,$handler:path) => {
            paths[$path][stringify!($method)] =
                operation($path, stringify!($method), stringify!($handler));
        };
    }
    endpoints!(describe);
    let mut inspect = json!(schemars::schema_for!(Inspect));
    for key in ["expected_target", "condition"] {
        inspect["properties"].as_object_mut().unwrap().remove(key);
    }
    // schemars' local definitions are rooted at the standalone schema.
    let defs = inspect
        .as_object_mut()
        .unwrap()
        .remove("$defs")
        .unwrap_or(json!({}));
    let mut schemas = json!({"Error":{"type":"object","required":["error"],"properties":{"error":{"type":"string","enum":protocol::ERROR_CODES}}}});
    schemas["Execution"] = json!({"type":"object","additionalProperties":false,"required":["thread_id"],"properties":{"thread_id":{"type":"integer","minimum":1,"maximum":i32::MAX,"description":"Kernel thread running this event. A request can move between threads and a thread can serve many requests. Never use it for request correlation."}}});
    schemas["CaptureEvent"] = json!({"type":"object","properties":{"execution":{"$ref":"#/components/schemas/Execution"}}});
    for (k, v) in defs.as_object().unwrap() {
        if !matches!(
            k.as_str(),
            "ExpectedTarget" | "Condition" | "Operator" | "Constant"
        ) {
            schemas[k] = v.clone();
        }
    }
    schemas["Inspect"] = serde_json::from_str(
        &inspect
            .to_string()
            .replace("#/$defs/", "#/components/schemas/"),
    )
    .unwrap();
    json!({"openapi":"3.1.0","info":{"title":"Application Live Debugger","version":"1"},"servers":[{"url":"/api/v1"}],"security":[{"bearer":[]}],"components":{"securitySchemes":{"bearer":{"type":"http","scheme":"bearer","bearerFormat":"JWT"}},"schemas":schemas},"paths":paths})
}
async fn openapi() -> Json<Value> {
    Json(document())
}
