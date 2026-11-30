//! Stable marker ABI supplied by the instrumented Axum/Tokio/SQLx adapter.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const VERSION: u8 = 1;
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Builtin {
    Http,
    Sql,
    Sync,
    Future,
    FutureTerminal,
}
impl Builtin {
    pub fn catalog() -> Value {
        let probes = [
            Self::Http,
            Self::Sql,
            Self::Sync,
            Self::Future,
            Self::FutureTerminal,
        ]
        .map(|probe| {
            json!({"probe":probe, "symbol":probe.symbol(), "variable":"measurement", "type":"u64",
                "location":"function_entry"})
        });
        json!({"adapter_version":VERSION,"fixture":{"axum":"0.8.9","hyper":"1.12.0","tokio":"1.54.1","sqlx":"0.9.0"},
            "requires":["instrumented marker ABI","approved build identity and symbol evidence","exact policy field grant"],"probes":probes})
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::Http => "ald_http_v1",
            Self::Sql => "ald_sql_v1",
            Self::Sync => "ald_sync_v1",
            Self::Future => "ald_future_v1",
            Self::FutureTerminal => "ald_future_terminal_v1",
        }
    }

    pub fn decode(self, word: u64) -> Option<Value> {
        let workload_tag = word >> 56;
        if !(1..=251).contains(&workload_tag) {
            return None;
        }
        let id = (word >> 32) & 0xffffff;
        let packed = word as u32;
        let (phase, elapsed, status) = match self {
            Self::Http => {
                let status = packed >> 22;
                if !(100..=599).contains(&status) {
                    return None;
                }
                ("end", packed & 0x3fffff, Some(status))
            }
            Self::Sql => ("end", packed & 0x3fffffff, None),
            Self::Sync => ("end", packed, None),
            Self::Future | Self::FutureTerminal => {
                let phase = match packed >> 29 {
                    1 if matches!(self, Self::Future) => "start",
                    2 if matches!(self, Self::Future) => "poll",
                    3 => "ready",
                    4 => "cancel",
                    _ => return None,
                };
                (phase, packed & 0x1fffffff, None)
            }
        };
        let limit = match self {
            Self::Http => 0x3fffff,
            Self::Future | Self::FutureTerminal => 0x1fffffff,
            Self::Sql => 0x3fffffff,
            _ => u32::MAX,
        };
        let fingerprint = if matches!(self, Self::Sql) {
            Some(match packed >> 30 {
                1 => "pg_sleep_length_v1",
                2 => "pg_sleep_octet_length_v1",
                _ => return None,
            })
        } else {
            None
        };
        let operation = if matches!(self, Self::FutureTerminal) {
            Self::Future
        } else {
            self
        };
        Some(
            json!({"request_id":(id != 0).then_some(id),"workload_tag":workload_tag,"operation":operation,"phase":phase,
            "elapsed_us":elapsed,"possibly_saturated":elapsed == limit,"http_status":status,
            "query_fingerprint":fingerprint}),
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    pub application_id: String,
    pub adapter_version: u8,
    pub probe: Builtin,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_only_the_versioned_scalar_contract() {
        let row = Builtin::Http
            .decode(1 << 56 | 42 << 32 | 503 << 22 | 900)
            .unwrap();
        assert_eq!(
            (
                row["http_status"].as_u64(),
                row["elapsed_us"].as_u64(),
                row["request_id"].as_u64()
            ),
            (Some(503), Some(900), Some(42))
        );
        assert!(Builtin::Http.decode(1).is_none());
        assert_eq!(
            Builtin::Future.decode(1 << 56 | 4 << 29).unwrap()["phase"],
            "cancel"
        );
        assert!(Builtin::Sql.decode(1 << 56 | 1 << 30).unwrap()["request_id"].is_null());
    }
}
