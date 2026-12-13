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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
}

#[derive(Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub op: Operator,
    pub value: Constant,
}

#[derive(Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[repr(u8)]
pub enum Operator {
    #[serde(rename = "==")]
    Eq = 1,
    #[serde(rename = "!=")]
    Ne,
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
}

#[derive(Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Constant {
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
}

impl Condition {
    pub fn checked_value(
        self,
        ty: crate::resolver::ValueType,
        width: u8,
    ) -> Result<u64, &'static str> {
        use crate::resolver::ValueType;
        let signed = match ty {
            ValueType::Bool => {
                return match self.value {
                    Constant::Bool(v) => Ok(v.into()),
                    _ => Err("invalid_request"),
                };
            }
            ValueType::Signed => true,
            ValueType::Unsigned => false,
            _ => return Err("unsupported_type"),
        };
        if !matches!(width, 1 | 2 | 4 | 8) {
            return Err("unsupported_type");
        }
        let value = match self.value {
            Constant::Unsigned(n) => i128::from(n),
            Constant::Signed(n) => i128::from(n),
            _ => return Err("invalid_request"),
        };
        let limit = 1i128 << (width * 8 - u8::from(signed));
        let min = if signed { -limit } else { 0 };
        if !(min..limit).contains(&value) {
            return Err("invalid_request");
        }
        Ok(value as u64)
    }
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
    pub condition: Option<Condition>,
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
        if request.condition.is_some() && matches!(field.location, Location::FunctionReturn {}) {
            return Err("unsupported_location");
        }
        Ok(AuthorizedField {
            condition: request.condition,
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
    fn condition_constants_fit_resolved_types() {
        use crate::resolver::ValueType::*;
        for width in [1, 2, 4, 8] {
            let half = 1i128 << (8 * width - 1);
            for (ty, min, max) in [(Signed, -half, half - 1), (Unsigned, 0, 2 * half - 1)] {
                for n in [min - 1, min, -1, 0, max, max + 1] {
                    let input = format!(r#"{{"op":"==","value":{n}}}"#);
                    let value = serde_json::from_str::<Condition>(&input)
                        .ok()
                        .and_then(|c| c.checked_value(ty, width).ok());
                    assert_eq!(value, (min..=max).contains(&n).then_some(n as u64));
                }
            }
        }
        assert!(serde_json::from_value::<crate::builtin::Activation>(json!({"application_id":"fixture","adapter_version":1,"probe":"http","condition":{"op":"==","value":0}})).is_err());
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
