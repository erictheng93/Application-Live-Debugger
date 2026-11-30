//! The same marker definitions as the Web fixture, driven by deterministic input.
#[path = "../../trace/src/markers.rs"]
mod markers;
use std::io::{BufRead, Write};
fn main() {
    let mut out = std::io::stdout().lock();
    for row in std::io::stdin().lock().lines() {
        let i: u32 = row.unwrap().parse().unwrap();
        let prefix = (u64::from(i % 251 + 1) << 56) | (u64::from(i) << 32);
        markers::ald_http_v1(prefix | 200 << 22 | 333);
        let code = match i {
            40 => 0u64,
            n if n % 2 == 0 => 2,
            _ => 1,
        };
        markers::ald_sql_v1(prefix | code << 30 | 75000);
        markers::ald_sync_v1(prefix | 34);
        markers::ald_future_v1(prefix | 3 << 29 | 7);
        markers::ald_future_terminal_v1(prefix | 3 << 29 | 7);
        let value = i64::from(i) - 50;
        writeln!(out, "{i},{value},{}", 17 * value + 3).unwrap();
        out.flush().unwrap();
    }
}
