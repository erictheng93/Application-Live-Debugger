//! Privileged operation receipts and bounded, coalesced policy denials.
use super::{MAX_SESSIONS, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ROTATE_BYTES: u64 = 4 * 1024 * 1024;
// At most 128 live or pending sessions. One bounded final receipt per
// session can still be recorded when admission reaches the archive limit.
const CLOSE_RECORD_BYTES: u64 = 4096;
const CLOSE_RESERVE: u64 = MAX_SESSIONS as u64 * CLOSE_RECORD_BYTES;
// Admission bytes each policy actor may add to the current file once the archive
// exists. The second reserve covers final records of sessions open at rotation.
const SHARED_BYTES: u64 = ROTATE_BYTES - 2 * CLOSE_RESERVE;
const ACK_TIMEOUT: Duration = Duration::from_secs(1);
// (actor, operation, reason). Session ids are not keys: clients choose them, so
// the map would no longer be bounded by policy actors x static codes.
type Counts = BTreeMap<(u32, &'static str, &'static str), u64>;
type Receipt = mpsc::Sender<Result<()>>;
// Bytes charged to each actor in the current audit file.
type Charges = BTreeMap<u32, u64>;

pub(super) struct Audit {
    operations: mpsc::SyncSender<(Value, Receipt)>,
    denials: Arc<Mutex<Counts>>,
    policy: String,
}

impl Audit {
    pub fn open(dir: PathBuf, policy: String, actors: usize) -> Result<Self> {
        let (operations, records) = mpsc::sync_channel::<(Value, Receipt)>(MAX_SESSIONS * 2);
        let operation_dir = dir.clone();
        let share = SHARED_BYTES / actors.max(1) as u64;
        let mut charges = scan(&dir.join("audit.jsonl"));
        thread::Builder::new()
            .name("ald-audit".into())
            .spawn(move || {
                for (record, receipt) in records {
                    let shares = Some((&mut charges, share));
                    let _ = receipt.send(append(&operation_dir, "audit", record, shares));
                }
            })
            .map_err(|_| "audit_failed")?;
        let denials = Arc::new(Mutex::new(Counts::new()));
        let pending = Arc::downgrade(&denials);
        let denial_policy = policy.clone();
        thread::Builder::new()
            .name("ald-denials".into())
            .spawn(move || {
                loop {
                    thread::sleep(Duration::from_secs(1));
                    let Some(shared) = pending.upgrade() else {
                        break;
                    };
                    let Ok(mut guard) = shared.lock() else { break };
                    let counts = std::mem::take(&mut *guard);
                    drop(guard);
                    if counts.is_empty() {
                        continue;
                    }
                    let rows: Vec<_> = counts.iter().map(|((actor, operation, reason), count)| {
                        json!({"actor":actor, "operation":operation, "result":reason, "count":count})
                    }).collect();
                    if append(
                        &dir,
                        "denials",
                        json!({"policy":denial_policy,"denials":rows}),
                        None,
                    )
                    .is_err()
                    {
                        let Ok(mut retry) = shared.lock() else { break };
                        for (key, n) in counts {
                            let entry = retry.entry(key).or_default();
                            *entry = entry.saturating_add(n);
                        }
                    }
                }
            })
            .map_err(|_| "audit_failed")?;
        Ok(Self {
            operations,
            denials,
            policy,
        })
    }

    pub fn record(&self, actor: u32, detail: Value) -> Result<()> {
        let (reply, recv) = mpsc::channel();
        let record = json!({"actor":actor,"policy":self.policy,"detail":detail});
        self.operations
            .try_send((record, reply))
            .map_err(|_| "audit_failed")?;
        recv.recv_timeout(ACK_TIMEOUT).map_err(|_| "audit_failed")?
    }

    // Only configured actor UIDs, static operation names and agent codes reach this map.
    pub fn denied(&self, actor: u32, operation: &'static str, reason: &'static str) {
        if let Ok(mut map) = self.denials.lock() {
            let n = map.entry((actor, operation, reason)).or_default();
            *n = n.saturating_add(1);
        }
    }
}

// One final record per session may use the reserve: stop, cancel or failed attach.
fn closing(record: &Value) -> bool {
    matches!(
        record.pointer("/detail/action").and_then(Value::as_str),
        Some("stop" | "cancel")
    ) || record.pointer("/detail/stage").and_then(Value::as_str) == Some("failed")
}

/// Share used by one row. A validated attach prepays its final record, so final
/// records charge nothing and stay writable after the actor's share is spent.
fn charge(record: &Value, row: u64) -> u64 {
    if closing(record) {
        0
    } else if record.pointer("/detail/stage").and_then(Value::as_str) == Some("validated") {
        row + CLOSE_RECORD_BYTES
    } else {
        row
    }
}

fn actor(record: &Value) -> Option<u32> {
    record["actor"].as_u64().and_then(|a| u32::try_from(a).ok())
}

/// Recharges rows already in the current file after a restart. Lines that do not
/// parse charge nobody; the file-wide admission limit still bounds them.
fn scan(path: &Path) -> Charges {
    let mut charges = Charges::new();
    let mut text = Vec::new();
    let read = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|f| f.take(ROTATE_BYTES).read_to_end(&mut text));
    if read.is_ok() {
        for line in text.split(|&b| b == b'\n') {
            let Ok(row) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            if let Some(actor) = actor(&row["record"]) {
                let used = charges.entry(actor).or_default();
                *used += charge(&row["record"], line.len() as u64 + 1);
            }
        }
    }
    charges
}

fn append(
    dir: &Path,
    name: &str,
    record: Value,
    mut shares: Option<(&mut Charges, u64)>,
) -> Result<()> {
    let path = dir.join(format!("{name}.jsonl"));
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "audit_failed")?
        .as_secs();
    let closing = closing(&record);
    let mut row = serde_json::to_vec(&json!({"time":timestamp,"record":&record}))
        .map_err(|_| "audit_failed")?;
    row.push(b'\n');
    let (actor, cost) = (actor(&record), charge(&record, row.len() as u64));
    if row.len() as u64 > ROTATE_BYTES || (closing && row.len() as u64 > CLOSE_RECORD_BYTES) {
        return Err("audit_failed");
    }
    let mut options = OpenOptions::new();
    options
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(&path).map_err(|_| "audit_failed")?;
    let meta = file.metadata().map_err(|_| "audit_failed")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("audit_failed");
    }
    let next_len = meta.len().saturating_add(row.len() as u64);
    let archive = dir.join(format!("{name}.previous.jsonl"));
    let archived = name == "audit" && archive.try_exists().map_err(|_| "audit_failed")?;
    // Once the archive waits for the operator, an actor that spent its share is
    // refused without consuming the admission space of any other actor.
    if let (Some((charges, share)), Some(actor)) = (shares.as_ref(), actor)
        && archived
        && charges
            .get(&actor)
            .copied()
            .unwrap_or(0)
            .saturating_add(cost)
            > *share
    {
        return Err("quota_exceeded");
    }
    if archived && next_len > ROTATE_BYTES - CLOSE_RESERVE && (!closing || next_len > ROTATE_BYTES)
    {
        return Err("audit_failed");
    }
    if next_len > ROTATE_BYTES {
        fs::rename(&path, archive).map_err(|_| "audit_failed")?;
        if let Some((charges, _)) = shares.as_mut() {
            charges.clear();
        }
        file = options
            .create_new(true)
            .open(path)
            .map_err(|_| "audit_failed")?;
    }
    let new_file = meta.len() == 0 || next_len > ROTATE_BYTES;
    if file.write_all(&row).is_err() {
        // A short write on a full filesystem must not splice two JSON records.
        file.set_len(if new_file { 0 } else { meta.len() })
            .map_err(|_| "audit_failed")?;
        return Err("audit_failed");
    }
    if let (Some((charges, _)), Some(actor)) = (shares, actor) {
        *charges.entry(actor).or_default() += cost;
    }
    file.sync_data().map_err(|_| "audit_failed")?;
    if new_file {
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| "audit_failed")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denials_never_wait_for_the_operation_writer() {
        let (operations, rows) = mpsc::sync_channel(1);
        let audit = Audit {
            operations,
            denials: Arc::default(),
            policy: "test".into(),
        };
        thread::scope(|scope| {
            let admission = scope.spawn(|| audit.record(7, json!({"action":"attach"})));
            let (_, receipt) = rows.recv_timeout(ACK_TIMEOUT).unwrap();
            audit.denied(8, "status", "unauthorized");
            assert_eq!(
                audit.denials.lock().unwrap()[&(8, "status", "unauthorized")],
                1
            );
            receipt.send(Ok(())).unwrap();
            assert_eq!(admission.join().unwrap(), Ok(()));
        });
    }

    #[test]
    fn final_records_are_prepaid_and_a_restart_recharges_each_actor() {
        let validated = json!({"actor":1000,"detail":{"action":"attach","stage":"validated"}});
        let cancel = json!({"actor":1000,"detail":{"action":"cancel"}});
        let failed = json!({"actor":1000,"detail":{"action":"attach","stage":"failed"}});
        let register = json!({"actor":1002,"detail":{"action":"register"}});
        assert_eq!(charge(&validated, 10), 10 + CLOSE_RECORD_BYTES);
        assert_eq!(charge(&register, 10), 10);
        assert_eq!((charge(&cancel, 10), charge(&failed, 10)), (0, 0));
        let rows: Vec<String> = [&validated, &cancel, &register]
            .iter()
            .map(|r| json!({"time":1,"record":r}).to_string())
            .collect();
        let path = std::env::temp_dir().join(format!("ald-audit-scan-{}", std::process::id()));
        fs::write(&path, format!("{}\n\0\0\0\n", rows.join("\n"))).unwrap();
        let charges = scan(&path);
        fs::remove_file(&path).unwrap();
        assert_eq!(
            charges,
            Charges::from([
                (1000, rows[0].len() as u64 + 1 + CLOSE_RECORD_BYTES),
                (1002, rows[2].len() as u64 + 1),
            ])
        );
    }
}
