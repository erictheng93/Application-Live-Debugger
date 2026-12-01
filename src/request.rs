//! Version-one diagnostic request shared by the CLI and MCP transports.
use serde::{Deserialize, Serialize};

#[derive(Clone, Hash, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Location {
    FunctionEntry {},
    FunctionReturn {},
    SourceLine { line: u32 },
}

#[derive(Clone, Hash, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub application_id: String,
    pub function: String,
    pub variable: String,
    pub location: Location,
}

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Inspect {
    application_id: String,
    function: String,
    variable: String,
    location: Location,
    #[serde(default = "default_duration")]
    #[schemars(range(min = 1, max = 30))]
    duration_seconds: u8,
    #[serde(default = "default_budget")]
    #[schemars(range(min = 1, max = 100))]
    max_events: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target: Option<ExpectedTarget>,
}

/// An optional, additional restriction on an existing host approval.
#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpectedTarget {
    pub pid: u32,
    pub boot_id: String,
    pub start_time_ticks: u64,
    pub build_id: String,
    pub sha256: String,
}

#[cfg(target_os = "linux")]
impl ExpectedTarget {
    pub fn matches(&self, a: &crate::target::Approval) -> bool {
        self.pid == a.pid
            && self.boot_id == a.boot_id
            && self.start_time_ticks == a.start_time_ticks
            && self.build_id == a.artifact.build_id
            && self.sha256 == a.artifact.sha256
    }
}

const fn default_duration() -> u8 {
    15
}
const fn default_budget() -> u8 {
    100
}

pub struct AuthorizedField<'a> {
    pub field: &'a Field,
    pub duration_seconds: u8,
    pub max_events: u8,
}

/// The transport must supply the grant list for the authenticated actor and
/// current target build. Return the trusted grant, never a client-supplied plan.
pub fn authorize<'a>(
    message: &[u8],
    grants: &'a [Field],
) -> Result<AuthorizedField<'a>, &'static str> {
    if message.len() > 4096 {
        return Err("invalid_request");
    }
    let request: Inspect = serde_json::from_slice(message).map_err(|_| "invalid_request")?;
    request.authorize(grants)
}

impl Inspect {
    pub fn application_id(&self) -> &str {
        &self.application_id
    }
    pub fn authorize(self, grants: &[Field]) -> Result<AuthorizedField<'_>, &'static str> {
        let request = self;
        if !(1..=30).contains(&request.duration_seconds) || !(1..=100).contains(&request.max_events)
        {
            return Err("quota_exceeded");
        }
        if matches!(request.location, Location::SourceLine { line: 0 }) {
            return Err("invalid_request");
        }
        let requested = Field {
            application_id: request.application_id,
            function: request.function,
            variable: request.variable,
            location: request.location,
        };
        let field = grants
            .iter()
            .find(|grant| **grant == requested)
            .ok_or("unauthorized")?;
        Ok(AuthorizedField {
            field,
            duration_seconds: request.duration_seconds,
            max_events: request.max_events,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_grant_and_limits_apply_before_capture() {
        let request = json!({"application_id":"fixture","function":"calculate_total","variable":"subtotal","location":{"kind":"source_line","line":15}});
        let grants = [serde_json::from_value(request.clone()).unwrap()];
        let data = serde_json::to_vec(&request).unwrap();
        let accepted = authorize(&data, &grants).unwrap();
        assert_eq!((accepted.duration_seconds, accepted.max_events), (15, 100));
        assert!(authorize(&data, &[]).is_err());
        for (key, value) in [
            ("variable", json!("secret")),
            ("application_id", json!("another")),
            ("duration_seconds", json!(31)),
            ("max_events", json!(0)),
            ("max_events", json!(101)),
            ("location", json!({"kind":"source_line","line":16})),
            (
                "location",
                json!({"kind":"source_line","line":15,"address":1}),
            ),
            ("shell", json!("unknown")),
            ("path", json!("/unregistered")),
        ] {
            let mut denied = request.clone();
            denied[key] = value;
            assert!(
                authorize(&serde_json::to_vec(&denied).unwrap(), &grants).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn schema_advertises_the_enforced_limits() {
        let schema = serde_json::to_value(schemars::schema_for!(Inspect)).unwrap();
        let props = &schema["properties"];
        for (name, max) in [("duration_seconds", 30), ("max_events", 100)] {
            assert_eq!(props[name]["minimum"], 1, "{name}");
            assert_eq!(props[name]["maximum"], max, "{name}");
        }
    }
}
