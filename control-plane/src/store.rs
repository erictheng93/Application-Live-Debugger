use crate::{ErrCode, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{path::Path, sync::Mutex};

pub struct Store {
    connection: Mutex<Connection>,
    snapshot_seconds: i64,
}

impl Store {
    pub fn open(path: &Path, snapshot_seconds: i64) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, actor TEXT NOT NULL, app TEXT NOT NULL, build TEXT NOT NULL, created INTEGER NOT NULL, live INTEGER NOT NULL, snapshot TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(at INTEGER NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS audit_time ON audit(at);
            CREATE TEMP TABLE approvals(actor TEXT NOT NULL, app TEXT NOT NULL, reviewer TEXT NOT NULL, digest TEXT NOT NULL,
                issued INTEGER NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(actor,app));
            CREATE TABLE IF NOT EXISTS revoked(actor TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS symbols(app TEXT, digest TEXT, build TEXT, revision TEXT, PRIMARY KEY(app,digest));")?;
        Ok(Self {
            connection: Mutex::new(db),
            snapshot_seconds,
        })
    }

    fn db(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|_| ErrCode("audit_failed"))
    }
    pub fn revoked(&self, actor: &str) -> Result<bool> {
        Ok(self.db()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM revoked WHERE actor=?)",
            [actor],
            |r| r.get(0),
        )?)
    }
    pub fn denied(&self, actor: &str) -> Result<()> {
        // At most one redacted denial summary per authenticated actor per minute.
        self.db()?.execute("INSERT INTO audit SELECT unixepoch(),?1,'','denied','{}' WHERE NOT EXISTS(SELECT 1 FROM audit WHERE at>unixepoch()-60 AND actor=?1 AND action='denied')",[actor])?;
        Ok(())
    }
    pub fn approve(
        &self,
        actor: &str,
        app: &str,
        reviewer: &str,
        digest: &str,
        plan: &Value,
        token_expiry: u64,
    ) -> Result<i64> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let expires=tx.query_row("INSERT OR REPLACE INTO approvals VALUES(?1,?2,?3,?4,unixepoch(),min(unixepoch()+60,?5)) RETURNING expires",
            params![actor,app,reviewer,digest,token_expiry],|r|r.get::<_,i64>(0))?;
        tx.execute(
            "INSERT INTO audit VALUES(unixepoch(),?,?,'approve',?)",
            params![
                reviewer,
                app,
                json!({"sha256":digest,"plan":plan,"expires_at":expires}).to_string()
            ],
        )?;
        tx.commit()?;
        Ok(expires)
    }
    pub fn consume(&self, actor: &str, app: &str, reviewer: &str, digest: &str) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        if tx.execute("DELETE FROM approvals WHERE actor=?1 AND app=?2 AND reviewer=?3 AND digest=?4
            AND issued<=unixepoch() AND expires>unixepoch() AND NOT EXISTS(SELECT 1 FROM revoked WHERE actor IN (?1,?3))",
            params![actor,app,reviewer,digest])? != 1 {return Err(ErrCode("unauthorized"))}
        tx.execute(
            "INSERT INTO audit VALUES(unixepoch(),?,?,'consume_approval',?)",
            params![
                actor,
                app,
                json!({"reviewer":reviewer,"sha256":digest}).to_string()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn revoke(&self, actor: &str, admin: &str) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO revoked VALUES(?)", [actor])?;
        tx.execute(
            "INSERT INTO audit VALUES(unixepoch(),?,'','revoke',?)",
            params![admin, json!({"subject":actor}).to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn register_symbols(
        &self,
        app: &str,
        digest: &str,
        build: &str,
        revision: &str,
        actor: &str,
    ) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO symbols VALUES(?,?,?,?)",
            params![app, digest, build, revision],
        )?;
        tx.execute(
            "INSERT INTO audit VALUES(unixepoch(),?,?,'symbols',?)",
            params![
                actor,
                app,
                json!({"sha256":digest,"build_id":build,"source_revision":revision}).to_string()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn symbols(&self, app: &str, digest: &str, build: &str, revision: &str) -> Result<bool> {
        Ok(self.db()?.query_row("SELECT EXISTS(SELECT 1 FROM symbols WHERE app=? AND digest=? AND build=? AND revision=?)",params![app,digest,build,revision],|r|r.get(0))?)
    }
    pub fn create(
        &self,
        id: u64,
        actor: &str,
        app: &str,
        build: &str,
        s: &Value,
        details: &Value,
    ) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,unixepoch(),1,?)",
            params![id, actor, app, build, s.to_string()],
        )?;
        tx.execute(
            "INSERT INTO audit VALUES(unixepoch(),?,?,'attach',?)",
            params![actor, app, details.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn owned(&self, id: u64, actor: &str) -> Result<(String, String, Value)> {
        let (app, build, s): (String, String, String) = self
            .db()?
            .query_row(
                "SELECT app,build,CASE WHEN created<=unixepoch()-?3 THEN json_set(snapshot,'$.events',json('[]'),'$.retention_expired',json('true')) ELSE snapshot END FROM sessions WHERE id=?1 AND actor=?2",
                params![id, actor,self.snapshot_seconds],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or(ErrCode("unauthorized"))?;
        Ok((
            app,
            build,
            super::session_event_shape(
                serde_json::from_str(&s).map_err(|_| ErrCode("audit_failed"))?,
            ),
        ))
    }
    pub fn ids(&self, actor: Option<&str>, live: bool) -> Result<Vec<(u64, String)>> {
        let db = self.db()?;
        let mut q=db.prepare("SELECT id,actor FROM sessions WHERE (?1 IS NULL OR actor=?1) AND (NOT ?2 OR live) ORDER BY created DESC,id DESC LIMIT CASE WHEN ?2 THEN -1 ELSE 16 END")?;
        Ok(
            q.query_map(params![actor, live], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?,
        )
    }
    pub fn retained(&self, id: u64) -> Result<bool> {
        Ok(self.db()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=? AND created>unixepoch()-?)",
            params![id, self.snapshot_seconds],
            |r| r.get(0),
        )?)
    }
    pub fn update(&self, id: u64, s: &Value) -> Result<bool> {
        let terminal = s["probe_detached"] == true || s["status"] == "failed";
        let mut db = self.db()?;
        let tx = db.transaction()?;
        let changed = tx.execute(
            "UPDATE sessions SET snapshot=CASE WHEN created<=unixepoch()-?4 THEN json_set(?1,'$.events',json('[]'),'$.retention_expired',json('true')) ELSE ?1 END,live=?2 WHERE id=?3 AND live",
            params![s.to_string(), !terminal, id,self.snapshot_seconds],
        )?;
        if terminal && changed == 1 {
            let mut details = json!({"session_id":id});
            for k in ["status", "captured", "dropped", "reason", "probe_detached"] {
                details[k] = s[k].clone();
            }
            tx.execute(
                "INSERT INTO audit SELECT unixepoch(),actor,app,'stop',? FROM sessions WHERE id=?",
                params![details.to_string(), id],
            )?;
        }
        tx.commit()?;
        Ok(terminal && changed == 1)
    }
    pub fn audit(
        &self,
        query: &crate::AuditQuery,
        applications: &Value,
        subjects: &Value,
    ) -> Result<Vec<Value>> {
        let db = self.db()?;
        let mut q=db.prepare("SELECT rowid,at,actor,target,action,details FROM audit
            WHERE at BETWEEN ?1 AND ?2 AND (?3 IS NULL OR actor=?3) AND (?4 IS NULL OR target=?4)
            AND (?5 IS NULL OR rowid < ?5) AND (target IN (SELECT value FROM json_each(?6))
              OR (target='' AND coalesce(json_extract(details,'$.subject'),actor) IN (SELECT value FROM json_each(?7))))
            ORDER BY rowid DESC LIMIT ?8")?;
        Ok(q.query_map(params![query.since.unwrap_or(0),query.until.unwrap_or(i64::MAX),query.actor,query.target,
            query.before, applications.to_string(),subjects.to_string(),query.limit.unwrap_or(1000)], |r| {
            let details:String=r.get(5)?;
            Ok(json!({"id":r.get::<_,i64>(0)?,"at":r.get::<_,i64>(1)?,"actor":r.get::<_,String>(2)?,"target":r.get::<_,String>(3)?,"action":r.get::<_,String>(4)?,"details":serde_json::from_str::<Value>(&details).map_err(|_|rusqlite::Error::InvalidQuery)?}))
        })?.collect::<rusqlite::Result<_>>()?)
    }
    pub fn prune(&self, snapshot_seconds: i64, audit_seconds: i64) -> Result<()> {
        let db = self.db()?;
        db.execute(
            "DELETE FROM sessions WHERE NOT live AND created <= unixepoch()-?",
            [snapshot_seconds],
        )?;
        // Keep live ownership until detach, even when the retention window is
        // shorter than the probe TTL. The retained stub contains no events.
        db.execute("UPDATE sessions SET snapshot=json_set(snapshot,'$.events',json('[]'),'$.retention_expired',json('true')) WHERE live AND created<=unixepoch()-? AND json_array_length(snapshot,'$.events')>0",[snapshot_seconds])?;
        db.execute(
            "DELETE FROM audit WHERE at <= unixepoch()-?",
            [audit_seconds],
        )?;
        Ok(())
    }
}
