//! Local projection and durable outbound queue. The service is responsible for
//! authenticating events and arbitrating fleet-wide loans before ingestion.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{path::Path, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DurableDeleteItem {
    pub device: String,
    pub serial: String,
    pub revision: i64,
    pub mode: String,
    pub reason: String,
    pub idempotency_key: String,
    pub state: String, // "pending" | "deleted" | "pending_ack" | "failed"
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DurableDeleteBatch {
    pub batch_id: String,
    pub actor: String,
    pub items: Vec<DurableDeleteItem>,
}

const PENDING_DELETE_BATCH_KEY: &str = "pending_delete_batch_v1";
const PENDING_FORCE_RETURN_BATCH_KEY: &str = "pending_force_return_batch_v1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DurableForceReturnItem {
    pub device_key: String,
    pub serial: String,
    pub employee: String,
    pub expected_loan_session_id: String,
    pub expected_loan_rev: i64,
    pub expected_revision: i64,
    pub idempotency_key: String,
    pub state: String, // "pending" | "returned" | "stale" | "failed"
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DurableForceReturnBatch {
    pub batch_id: String,
    pub actor: String,
    pub reason: String,
    pub items: Vec<DurableForceReturnItem>,
}

pub struct Store(Connection);

#[derive(Debug, PartialEq, Eq)]
pub enum Apply { Applied, Duplicate, Conflict, Gap }

pub struct LoanEvent<'a> {
    pub id: &'a str,
    pub device: &'a str,
    pub revision: i64,
    pub session: &'a str,
    pub employee: &'a str,
    pub name: &'a str,
    pub contractor: &'a str,
    pub at: i64,
    pub returned: bool,
    pub returned_by: &'a str,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch("
          CREATE TABLE IF NOT EXISTS device_revision(
            device TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision >= 0));
          CREATE TABLE IF NOT EXISTS loan_history(
            session TEXT PRIMARY KEY, device TEXT NOT NULL, employee TEXT NOT NULL,
            name TEXT NOT NULL, contractor TEXT NOT NULL, borrowed_at INTEGER NOT NULL,
            returned_at INTEGER CHECK(returned_at IS NULL OR returned_at >= borrowed_at));
          CREATE UNIQUE INDEX IF NOT EXISTS one_active_loan ON loan_history(device)
            WHERE returned_at IS NULL;
          CREATE INDEX IF NOT EXISTS loan_employee ON loan_history(employee, borrowed_at);
          CREATE TABLE IF NOT EXISTS inbox(
            id TEXT PRIMARY KEY, device TEXT NOT NULL, revision INTEGER NOT NULL,
            session TEXT NOT NULL, employee TEXT NOT NULL, name TEXT NOT NULL,
            contractor TEXT NOT NULL, at INTEGER NOT NULL, returned INTEGER NOT NULL,
            UNIQUE(device, revision));
          CREATE TABLE IF NOT EXISTS outbox(
            sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
            payload BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS local_settings(key TEXT PRIMARY KEY, value BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS history_archive(session TEXT PRIMARY KEY,device_key TEXT NOT NULL,serial TEXT NOT NULL,employee TEXT NOT NULL,name TEXT NOT NULL,contractor TEXT NOT NULL,borrowed_at INTEGER NOT NULL,returned_at INTEGER,broken INTEGER NOT NULL,revision INTEGER NOT NULL);
          CREATE INDEX IF NOT EXISTS history_archive_revision ON history_archive(revision,session);
          CREATE TABLE IF NOT EXISTS retained_relay_events(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS employee_cache(code TEXT PRIMARY KEY, name TEXT NOT NULL, contractor TEXT NOT NULL, verified_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS sync_meta(id INTEGER PRIMARY KEY CHECK(id=1), state_cursor INTEGER NOT NULL);
          INSERT OR IGNORE INTO sync_meta VALUES(1,0);
          CREATE TABLE IF NOT EXISTS device_snapshot(device_key TEXT PRIMARY KEY, state_rev INTEGER NOT NULL, payload TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS device_snapshot_revision ON device_snapshot(state_rev);
          CREATE TABLE IF NOT EXISTS global_policy(
            package TEXT PRIMARY KEY, allowed INTEGER NOT NULL CHECK(allowed IN (0,1)));
          CREATE TABLE IF NOT EXISTS device_policy(
            device TEXT NOT NULL, package TEXT NOT NULL,
            allowed INTEGER NOT NULL CHECK(allowed IN (0,1)), PRIMARY KEY(device, package));
          CREATE TABLE IF NOT EXISTS manager_lock_audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
            event TEXT NOT NULL, actor TEXT NOT NULL, method TEXT NOT NULL,
            detail TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS manager_lock_audit_at ON manager_lock_audit(at DESC);
        ")?;
        Self::ensure_column(&conn, "loan_history", "returned_by", "TEXT NOT NULL DEFAULT ''")?;
        Self::ensure_column(&conn, "inbox", "returned_by", "TEXT NOT NULL DEFAULT ''")?;
        Self::ensure_column(&conn, "history_archive", "returned_by", "TEXT NOT NULL DEFAULT ''")?;
        Ok(Self(conn))
    }

    fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> rusqlite::Result<()> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let exists = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == column);
        if !exists {
            conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"), [])?;
        }
        Ok(())
    }

    /// Call only after verifying authenticated service envelope. No local
    /// timestamp ordering or last-write-wins; missing revisions require replay.
    pub fn apply_loan(&mut self, e: &LoanEvent<'_>) -> rusqlite::Result<Apply> {
        if e.id.is_empty() || e.device.is_empty() || e.session.is_empty()
            || e.employee.is_empty() || e.revision <= 0 || e.at <= 0 {
            return Ok(Apply::Conflict);
        }
        let t = self.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let seen: Option<bool> = t.query_row(
            "SELECT device=?2 AND revision=?3 AND session=?4 AND employee=?5 AND name=?6 AND contractor=?7 AND at=?8 AND returned=?9 FROM inbox WHERE id=?1",
            params![e.id,e.device,e.revision,e.session,e.employee,e.name,e.contractor,e.at,e.returned],
            |r| r.get(0)).optional()?;
        if let Some(same) = seen {
            return Ok(if same { Apply::Duplicate } else { Apply::Conflict });
        }
        let current: i64 = t.query_row("SELECT revision FROM device_revision WHERE device=?1",
            [e.device], |r| r.get(0)).optional()?.unwrap_or(0);
        if e.revision <= current { return Ok(Apply::Conflict); }
        if Some(e.revision) != current.checked_add(1) { return Ok(Apply::Gap); }
        let changed = if e.returned {
            t.execute("UPDATE loan_history SET returned_at=?1, returned_by=?5 WHERE session=?2 AND device=?3 AND employee=?4 AND returned_at IS NULL AND borrowed_at<=?1",
                params![e.at,e.session,e.device,e.employee,e.returned_by])?
        } else {
            t.execute("INSERT INTO loan_history(session,device,employee,name,contractor,borrowed_at,returned_by) SELECT ?1,?2,?3,?4,?5,?6,'' WHERE NOT EXISTS(SELECT 1 FROM loan_history WHERE session=?1 OR (device=?2 AND returned_at IS NULL))",
                params![e.session,e.device,e.employee,e.name,e.contractor,e.at])?
        };
        if changed != 1 { return Ok(Apply::Conflict); }
        t.execute("INSERT INTO inbox(id,device,revision,session,employee,name,contractor,at,returned,returned_by) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![e.id,e.device,e.revision,e.session,e.employee,e.name,e.contractor,e.at,e.returned,if e.returned { e.returned_by } else { "" }])?;
        t.execute("INSERT INTO device_revision VALUES (?1,?2) ON CONFLICT(device) DO UPDATE SET revision=excluded.revision",params![e.device,e.revision])?;
        t.commit()?;
        Ok(Apply::Applied)
    }

    /// Retain until authenticated service confirms durable acceptance. Reusing
    /// an ID with different bytes is rejected rather than silently overwriting.
    pub fn enqueue(&self, id: &str, payload: &[u8]) -> rusqlite::Result<bool> {
        if id.is_empty() || payload.is_empty() || payload.len() > 262_144 { return Ok(false); }
        self.0.execute("INSERT INTO outbox(id,payload) VALUES (?1,?2) ON CONFLICT(id) DO NOTHING",params![id,payload])?;
        self.0.query_row("SELECT payload=?2 FROM outbox WHERE id=?1",params![id,payload],|r|r.get(0))
    }
    pub fn pending(&self, limit: u32) -> rusqlite::Result<Vec<(String,Vec<u8>)>> {
        let mut stmt=self.0.prepare("SELECT id,payload FROM outbox ORDER BY sequence LIMIT ?1")?;
        let rows=stmt.query_map([limit.min(100)],|r|Ok((r.get(0)?,r.get(1)?)))?;
        rows.collect()
    }
    pub fn acknowledge(&self, id: &str) -> rusqlite::Result<()> {
        self.0.execute("DELETE FROM outbox WHERE id=?1",[id])?;
        Ok(())
    }
    pub fn setting(&self,key:&str)->rusqlite::Result<Option<Vec<u8>>>{
        self.0.query_row("SELECT value FROM local_settings WHERE key=?1",[key],|r|r.get(0)).optional()
    }
    pub fn save_setting(&self,key:&str,value:&[u8])->rusqlite::Result<()>{
        self.0.execute("INSERT INTO local_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,value])?;
        Ok(())
    }
    /// Invalidate the stored values before deletion so a failed DELETE
    /// leaves only empty values.
    /// Persist durable delete batch plan & per-item progress before/during mutation.
    /// Never stores OTP, proof, or session token.
    pub fn save_delete_batch(&self, batch: &DurableDeleteBatch) -> rusqlite::Result<()> {
        let raw = serde_json::to_vec(batch).map_err(|_| rusqlite::Error::InvalidQuery)?;
        self.save_setting(PENDING_DELETE_BATCH_KEY, &raw)
    }

    pub fn load_delete_batch(&self) -> rusqlite::Result<Option<DurableDeleteBatch>> {
        match self.setting(PENDING_DELETE_BATCH_KEY)? {
            None => Ok(None),
            Some(raw) if raw.is_empty() => Ok(None),
            Some(raw) => serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|_| rusqlite::Error::InvalidQuery),
        }
    }

    pub fn clear_delete_batch(&self) -> rusqlite::Result<()> {
        self.erase_setting(PENDING_DELETE_BATCH_KEY)
    }

    /// Execute or resume a durable delete batch. Persists the approved scope &
    /// per-item keys BEFORE calling `send`, persists progress after each item,
    /// reuses exact original revision/idempotency_key on resume, and clears only
    /// when every item has reached a terminal accepted state.
    pub fn execute_durable_delete_batch<F>(
        &self,
        batch_id: &str,
        actor: &str,
        planned_items: Vec<DurableDeleteItem>,
        mut send: F,
    ) -> Result<DurableDeleteBatch, String>
    where
        F: FnMut(&DurableDeleteItem) -> Result<serde_json::Value, String>,
    {
        let mut batch = match self.load_delete_batch().map_err(|_| "Lỗi đọc batch xóa local")? {
            Some(existing) if existing.batch_id == batch_id => existing,
            _ => DurableDeleteBatch {
                batch_id: batch_id.to_owned(),
                actor: actor.to_owned(),
                items: planned_items,
            },
        };
        // Persist approved batch plan & per-item keys BEFORE any server mutation.
        self.save_delete_batch(&batch).map_err(|_| "Không lưu được trạng thái batch xóa local")?;

        for idx in 0..batch.items.len() {
            if matches!(batch.items[idx].state.as_str(), "deleted" | "pending_ack") {
                continue;
            }
            let item = batch.items[idx].clone();
            match send(&item) {
                Ok(resp) => {
                    let deleted = resp.get("deleted").and_then(serde_json::Value::as_bool) == Some(true)
                        && resp.get("delete_revision").and_then(serde_json::Value::as_i64).unwrap_or(0) > 0;
                    let pending_ack = resp.get("pending").and_then(serde_json::Value::as_bool) == Some(true)
                        && resp.get("revision").and_then(serde_json::Value::as_i64).unwrap_or(0) > 0;
                    if deleted {
                        batch.items[idx].state = "deleted".into();
                        batch.items[idx].detail.clear();
                    } else if pending_ack {
                        batch.items[idx].state = "pending_ack".into();
                        batch.items[idx].detail = "chờ PDA xác nhận an toàn".into();
                    } else {
                        batch.items[idx].state = "failed".into();
                        batch.items[idx].detail = "chưa xác nhận xóa".into();
                    }
                }
                Err(e) => {
                    batch.items[idx].state = "failed".into();
                    batch.items[idx].detail = e;
                }
            }
            self.save_delete_batch(&batch).map_err(|_| "Không lưu được tiến độ batch xóa local")?;
        }

        let all_done = batch.items.iter().all(|i| matches!(i.state.as_str(), "deleted" | "pending_ack"));
        if all_done {
            let _ = self.clear_delete_batch();
        }
        Ok(batch)
    }

    /// Persist durable server-immediate force-return batch plan & per-item progress.
    /// Captures exact device_key, loan session, loan_rev, state_rev, and idempotency_key.
    /// Never stores tokens, OTPs, or secrets.
    pub fn save_force_return_batch(&self, batch: &DurableForceReturnBatch) -> rusqlite::Result<()> {
        let raw = serde_json::to_vec(batch).map_err(|_| rusqlite::Error::InvalidQuery)?;
        self.save_setting(PENDING_FORCE_RETURN_BATCH_KEY, &raw)
    }

    pub fn load_force_return_batch(&self) -> rusqlite::Result<Option<DurableForceReturnBatch>> {
        match self.setting(PENDING_FORCE_RETURN_BATCH_KEY)? {
            None => Ok(None),
            Some(raw) if raw.is_empty() => Ok(None),
            Some(raw) => serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|_| rusqlite::Error::InvalidQuery),
        }
    }

    pub fn clear_force_return_batch(&self) -> rusqlite::Result<()> {
        self.erase_setting(PENDING_FORCE_RETURN_BATCH_KEY)
    }

    /// Execute or resume a durable server-immediate force-return batch.
    /// Never substitutes a newer session on retry; clears only when every item is returned.
    pub fn execute_durable_force_return_batch<F>(
        &self,
        batch_id: &str,
        actor: &str,
        reason: &str,
        planned_items: Vec<DurableForceReturnItem>,
        mut send: F,
    ) -> Result<DurableForceReturnBatch, String>
    where
        F: FnMut(&DurableForceReturnItem) -> Result<serde_json::Value, String>,
    {
        let mut batch = match self.load_force_return_batch().map_err(|_| "Lỗi đọc batch thoát MNV local")? {
            Some(existing) if existing.batch_id == batch_id => existing,
            _ => DurableForceReturnBatch {
                batch_id: batch_id.to_owned(),
                actor: actor.to_owned(),
                reason: reason.to_owned(),
                items: planned_items,
            },
        };
        self.save_force_return_batch(&batch).map_err(|_| "Không lưu được trạng thái batch thoát MNV local")?;

        for idx in 0..batch.items.len() {
            if batch.items[idx].state == "returned" {
                continue;
            }
            let item = batch.items[idx].clone();
            match send(&item) {
                Ok(resp) => {
                    let returned = resp.get("returned").and_then(serde_json::Value::as_bool) == Some(true)
                        && resp.get("server_closed").and_then(serde_json::Value::as_bool) == Some(true)
                        && resp.get("loan_rev").and_then(serde_json::Value::as_i64).unwrap_or(0) > 0;
                    if returned {
                        batch.items[idx].state = "returned".into();
                        let synced = resp.get("device_synced").and_then(serde_json::Value::as_bool) == Some(true);
                        let picker_st = resp.get("picker_revoke_status").and_then(serde_json::Value::as_str).unwrap_or("");
                        let launcher_txt = if synced { "Launcher đã đồng bộ" } else { "Launcher chờ đồng bộ" };
                        let picker_txt = match picker_st {
                            "COMPLETED" => "Báo hàng: Đã gửi yêu cầu",
                            "PENDING" | "FENCE_PENDING" => "Báo hàng: Đang chờ gửi",
                            "FAILED_RETRYABLE" => "Báo hàng: Đang thử lại",
                            "FAILED_PERMANENT" => "Báo hàng: Lỗi gửi yêu cầu",
                            "SKIPPED_NEWER_SESSION" => "Báo hàng: Bỏ qua (phiên mới)",
                            "SKIPPED_NO_BINDING" => "Báo hàng: Không gắn phiên",
                            "DISABLED" => "Báo hàng: Đã tắt",
                            _ => "Báo hàng: Chưa rõ",
                        };
                        batch.items[idx].detail = format!("Service đã đóng • {launcher_txt} • {picker_txt}");
                    } else {
                        batch.items[idx].state = "failed".into();
                        batch.items[idx].detail = "Service chưa xác nhận thoát MNV trên server".into();
                    }
                }
                Err(e) => {
                    let lower = e.to_ascii_lowercase();
                    if e.contains("PDA_STATE_CHANGED") || e.contains("NO_ACTIVE_LOAN") || lower.contains("thay đổi") || lower.contains("409") {
                        batch.items[idx].state = "stale".into();
                        batch.items[idx].detail = format!("Trạng thái thay đổi — cần xem lại ({e})");
                    } else {
                        batch.items[idx].state = "failed".into();
                        batch.items[idx].detail = e;
                    }
                }
            }
            self.save_force_return_batch(&batch).map_err(|_| "Không lưu được tiến độ batch thoát MNV local")?;
        }

        let all_done = batch.items.iter().all(|i| i.state == "returned");
        if all_done {
            let _ = self.clear_force_return_batch();
        }
        Ok(batch)
    }

    pub fn erase_setting(&self, key: &str) -> rusqlite::Result<()> {
        self.0.execute("UPDATE local_settings SET value = X'' WHERE key = ?1", [key])?;
        self.0.execute("DELETE FROM local_settings WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn commit_pairing(&self,key:&str,blob:&[u8],draft:&str)->rusqlite::Result<()> {
        let tx=self.0.unchecked_transaction()?;
        tx.execute("UPDATE local_settings SET value=X'' WHERE key=?1",[draft])?;
        tx.execute("INSERT INTO local_settings VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,blob])?;
        tx.commit()
    }

    /// Durable, secret-free audit trail for screen-lock events. The caller must
    /// pass only a fixed event/method identifier and a non-sensitive detail.
    pub fn append_lock_audit(&self,at:i64,event:&str,actor:&str,method:&str,detail:&str)->rusqlite::Result<()>{
        let clean=|value:&str,limit:usize|value.chars().filter(|c|!c.is_control()).take(limit).collect::<String>();
        self.0.execute("INSERT INTO manager_lock_audit(at,event,actor,method,detail) VALUES(?1,?2,?3,?4,?5)",params![at,clean(event,64),clean(actor,128),clean(method,32),clean(detail,256)])?;
        Ok(())
    }
    /// Bounded read used by tests and local diagnostics; never exports secrets.
    pub fn lock_audit_entries(&self,limit:u32)->rusqlite::Result<Vec<(i64,String,String,String,String)>>{
        let mut stmt=self.0.prepare("SELECT at,event,actor,method,detail FROM manager_lock_audit ORDER BY id DESC LIMIT ?1")?;
        let rows=stmt.query_map([limit.min(500)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        rows.collect()
    }
    pub fn cache_employee(&self,e:&crate::directory::Employee,at:i64)->rusqlite::Result<()>{
        self.0.execute("INSERT INTO employee_cache VALUES(?1,?2,?3,?4) ON CONFLICT(code) DO UPDATE SET name=excluded.name,contractor=excluded.contractor,verified_at=excluded.verified_at",params![e.code.to_ascii_lowercase(),e.name,e.contractor,at])?;
        Ok(())
    }
    pub fn cached_employee(&self,code:&str)->rusqlite::Result<Option<crate::directory::Employee>>{
        self.0.query_row("SELECT code,name,contractor FROM employee_cache WHERE code=?1",[code.to_ascii_lowercase()],|r|Ok(crate::directory::Employee{code:r.get(0)?,name:r.get(1)?,contractor:r.get(2)?})).optional()
    }
    pub fn remove_employee(&self,code:&str)->rusqlite::Result<()>{
        self.0.execute("DELETE FROM employee_cache WHERE code=?1",[code.to_ascii_lowercase()])?;Ok(())
    }
    pub fn history_page(&self,limit:u32,offset:u32)->rusqlite::Result<Vec<serde_json::Value>>{
        let mut stmt=self.0.prepare("SELECT h.session,h.device,COALESCE(json_extract(d.payload,'$.serial'),h.device),h.employee,h.name,h.contractor,h.borrowed_at,h.returned_at,h.returned_by FROM loan_history h LEFT JOIN device_snapshot d ON d.device_key=h.device ORDER BY h.borrowed_at DESC LIMIT ?1 OFFSET ?2")?;
        let rows=stmt.query_map(params![limit.min(200),offset],|r|Ok(serde_json::json!({
            "session":r.get::<_,String>(0)?,"device_key":r.get::<_,String>(1)?,"serial":r.get::<_,String>(2)?,
            "employee":r.get::<_,String>(3)?,"name":r.get::<_,String>(4)?,"contractor":r.get::<_,String>(5)?,
            "borrowed_at":r.get::<_,i64>(6)?,"returned_at":r.get::<_,Option<i64>>(7)?,"returned_by":r.get::<_,String>(8)?
        })))?;
        rows.collect()
    }

    pub fn archive_cursor(&self)->rusqlite::Result<(i64,String)>{
        Ok(self.0.query_row("SELECT revision,session FROM history_archive ORDER BY revision DESC,session DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.unwrap_or((0,String::new())))
    }
    pub fn apply_archive(&mut self,rows:&[serde_json::Value])->rusqlite::Result<()>{
        let t=self.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for row in rows{
            let st=|key:&str|row[key].as_str().ok_or(rusqlite::Error::InvalidQuery);
            let num=|key:&str|row[key].as_i64().ok_or(rusqlite::Error::InvalidQuery);
            let broken=num("broken")?;
            let returned_by=row.get("returned_by").and_then(serde_json::Value::as_str).unwrap_or("");
            if !(0..=1).contains(&broken)||num("borrowed_at")?<=0||num("revision")?<0{return Err(rusqlite::Error::InvalidQuery);}
            t.execute("INSERT INTO history_archive(session,device_key,serial,employee,name,contractor,borrowed_at,returned_at,broken,revision,returned_by) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(session) DO UPDATE SET returned_at=excluded.returned_at,broken=excluded.broken,revision=excluded.revision,returned_by=CASE WHEN excluded.returned_by<>'' THEN excluded.returned_by ELSE history_archive.returned_by END WHERE excluded.revision>=history_archive.revision",
                params![st("session")?,st("device_key")?,st("serial")?,st("employee")?,st("name")?,st("contractor")?,num("borrowed_at")?,row["returned_at"].as_i64(),broken,num("revision")?,returned_by])?;
        }
        t.commit()
    }
    pub fn journal_rows(&self)->rusqlite::Result<Vec<serde_json::Value>>{
        let mut stmt=self.0.prepare("SELECT session,device_key,serial,employee,name,contractor,borrowed_at,returned_at,broken,returned_by FROM history_archive UNION ALL SELECT h.session,h.device,COALESCE(json_extract(d.payload,'$.serial'),h.device),h.employee,h.name,h.contractor,h.borrowed_at,h.returned_at,0,h.returned_by FROM loan_history h LEFT JOIN device_snapshot d ON d.device_key=h.device WHERE NOT EXISTS(SELECT 1 FROM history_archive a WHERE a.session=h.session) ORDER BY borrowed_at DESC")?;
        let rows=stmt.query_map([],|r|Ok(serde_json::json!({"session":r.get::<_,String>(0)?,"device_key":r.get::<_,String>(1)?,"serial":r.get::<_,String>(2)?,"employee":r.get::<_,String>(3)?,"name":r.get::<_,String>(4)?,"contractor":r.get::<_,String>(5)?,"borrowed_at":r.get::<_,i64>(6)?,"returned_at":r.get::<_,Option<i64>>(7)?,"broken":r.get::<_,i64>(8)?!=0,"returned_by":r.get::<_,String>(9)?})))?;
        rows.collect()
    }
    pub fn history_cursor(&self)->rusqlite::Result<i64>{
        match self.setting("history_cursor")?{
            None=>Ok(0),
            Some(v)=>{let raw:[u8;8]=v.try_into().map_err(|_|rusqlite::Error::InvalidQuery)?;
                let n=i64::from_le_bytes(raw);if n<0{return Err(rusqlite::Error::InvalidQuery);}Ok(n)}
        }
    }
    /// Advance only after every event in the contiguous server page was committed.
    pub fn advance_history_cursor(&self,expected:i64,next:i64)->rusqlite::Result<()>{
        if self.history_cursor()?!=expected||next<expected{return Err(rusqlite::Error::InvalidQuery);}
        self.save_setting("history_cursor",&next.to_le_bytes())
    }
    /// A server retention gap does not prevent current-device management.
    /// Preserve all surviving events as raw authenticated records, without
    /// inventing missing per-device revisions or closing historical loans.
    pub fn retain_gap_page(&mut self,expected:i64,floor:i64,events:&[(i64,String)])->rusqlite::Result<i64>{
        if self.history_cursor()?!=expected||floor<0||events.len()>100{return Err(rusqlite::Error::InvalidQuery);}
        let t=self.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut next=expected.max(floor);
        let mut previous=None;
        for (seq,payload) in events{
            if *seq<=floor||previous.is_some_and(|n:i64|n.checked_add(1)!=Some(*seq))||*seq>next.saturating_add(1){
                return Err(rusqlite::Error::InvalidQuery);
            }
            previous=Some(*seq);
            if *seq<=expected{
                let saved:Option<String>=t.query_row("SELECT payload FROM retained_relay_events WHERE seq=?1",[seq],|r|r.get(0)).optional()?;
                if let Some(v)=saved{if v!=*payload{return Err(rusqlite::Error::InvalidQuery);}}
                continue;
            }
            t.execute("INSERT INTO retained_relay_events(seq,payload) VALUES(?1,?2)",params![seq,payload])?;
            next=*seq;
        }
        t.execute("INSERT OR IGNORE INTO local_settings VALUES('history_incomplete',?1)",[&floor.to_le_bytes()[..]])?;
        t.execute("INSERT INTO local_settings VALUES('history_cursor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[&next.to_le_bytes()[..]])?;
        t.commit()?;Ok(next)
    }
    pub fn history_incomplete(&self)->rusqlite::Result<bool>{Ok(self.setting("history_incomplete")?.is_some())}
    /// Export only the immutable loan ledger, not operator identity or secrets.
    pub fn export_history(&self)->rusqlite::Result<serde_json::Value>{
        if self.history_incomplete()?{return Err(rusqlite::Error::InvalidQuery);}
        let cursor=self.history_cursor()?;
        let mut stmt=self.0.prepare("SELECT id,device,revision,session,employee,name,contractor,at,returned,returned_by FROM inbox ORDER BY device,revision")?;
        let rows=stmt.query_map([],|r|Ok(serde_json::json!({
            "id":r.get::<_,String>(0)?,"device":r.get::<_,String>(1)?,"revision":r.get::<_,i64>(2)?,
            "session":r.get::<_,String>(3)?,"employee":r.get::<_,String>(4)?,"name":r.get::<_,String>(5)?,
            "contractor":r.get::<_,String>(6)?,"at":r.get::<_,i64>(7)?,"returned":r.get::<_,bool>(8)?,
            "returned_by":r.get::<_,String>(9)?
        })))?;
        let events:Vec<serde_json::Value>=rows.collect::<rusqlite::Result<_>>()?;
        // A completed page advances by exactly one per event. Refuse to
        // export between partial-page commits and cursor advancement.
        if events.len() as i64!=cursor{return Err(rusqlite::Error::InvalidQuery);}
        Ok(serde_json::json!({"schema":1,"cursor":cursor,"events":events}))
    }
    /// Fresh, unregistered databases only. One transaction so an invalid
    /// backup cannot leave a partially restored history.
    pub fn import_history(&mut self,backup:&serde_json::Value)->rusqlite::Result<()>{
        if self.setting("relay_registered")?.is_some()||self.history_cursor()?!=0||
            self.0.query_row("SELECT count(*) FROM inbox",[],|r|r.get::<_,i64>(0))?!=0{return Err(rusqlite::Error::InvalidQuery);}
        let cursor=backup.get("cursor").and_then(serde_json::Value::as_i64).ok_or(rusqlite::Error::InvalidQuery)?;
        let events=backup.get("events").and_then(serde_json::Value::as_array).ok_or(rusqlite::Error::InvalidQuery)?;
        if backup.get("schema").and_then(serde_json::Value::as_i64)!=Some(1)||cursor<0||events.len() as i64!=cursor{return Err(rusqlite::Error::InvalidQuery);}
        let t=self.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for e in events{
            let str_field=|k:&str|e.get(k).and_then(serde_json::Value::as_str).ok_or(rusqlite::Error::InvalidQuery);
            let int_field=|k:&str|e.get(k).and_then(serde_json::Value::as_i64).ok_or(rusqlite::Error::InvalidQuery);
            let (id,device,rev,session,employee,name,contractor,at,returned)=(str_field("id")?,str_field("device")?,int_field("revision")?,str_field("session")?,str_field("employee")?,str_field("name")?,str_field("contractor")?,int_field("at")?,e.get("returned").and_then(serde_json::Value::as_bool).ok_or(rusqlite::Error::InvalidQuery)?);
            let prev:i64=t.query_row("SELECT revision FROM device_revision WHERE device=?1",[device],|r|r.get(0)).optional()?.unwrap_or(0);
            if id.is_empty()||device.is_empty()||session.is_empty()||employee.is_empty()||at<=0||prev.checked_add(1)!=Some(rev){return Err(rusqlite::Error::InvalidQuery);}
            let returned_by=e.get("returned_by").and_then(serde_json::Value::as_str).unwrap_or("");
            let changed=if returned{
                t.execute("UPDATE loan_history SET returned_at=?1, returned_by=?7 WHERE session=?2 AND device=?3 AND employee=?4 AND name=?5 AND contractor=?6 AND returned_at IS NULL AND borrowed_at<=?1",params![at,session,device,employee,name,contractor,returned_by])?
            }else{
                t.execute("INSERT INTO loan_history(session,device,employee,name,contractor,borrowed_at,returned_by) VALUES(?1,?2,?3,?4,?5,?6,'')",params![session,device,employee,name,contractor,at])?
            };
            if changed!=1{return Err(rusqlite::Error::InvalidQuery);}
            t.execute("INSERT INTO inbox(id,device,revision,session,employee,name,contractor,at,returned,returned_by) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![id,device,rev,session,employee,name,contractor,at,returned,if returned { returned_by } else { "" }])?;
            t.execute("INSERT INTO device_revision VALUES(?1,?2) ON CONFLICT(device) DO UPDATE SET revision=excluded.revision",params![device,rev])?;
        }
        t.execute("INSERT INTO local_settings VALUES('history_cursor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[cursor.to_le_bytes().as_slice()])?;
        t.commit()
    }
    pub fn state_cursor(&self)->rusqlite::Result<i64>{
        self.0.query_row("SELECT state_cursor FROM sync_meta WHERE id=1",[],|r|r.get(0))
    }
    pub fn save_device_page(&mut self,expected:i64,next:i64,devices:&[serde_json::Value])->rusqlite::Result<()>{
        let t=self.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current:i64=t.query_row("SELECT state_cursor FROM sync_meta WHERE id=1",[],|r|r.get(0))?;
        if current!=expected||next<current||devices.len()>100{return Err(rusqlite::Error::InvalidQuery);}
        let mut previous=current;
        for item in devices{
            let key=item.get("device_key").and_then(serde_json::Value::as_str).ok_or(rusqlite::Error::InvalidQuery)?;
            let rev=item.get("state_rev").and_then(serde_json::Value::as_i64).ok_or(rusqlite::Error::InvalidQuery)?;
            if key.len()!=64||!key.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||rev<=previous||rev>next||item.get("credential_hash").is_some(){
                return Err(rusqlite::Error::InvalidQuery);
            }
            if item.get("deleted").and_then(serde_json::Value::as_bool)==Some(true){
                // A revision-bound authenticated deletion marker is not a device.
                // Retain loan history/inbox and device revision for replay safety.
                if item.as_object().is_none_or(|obj|obj.keys().any(|k|!matches!(k.as_str(),"device_key"|"state_rev"|"deleted"))){return Err(rusqlite::Error::InvalidQuery);}
                t.execute("DELETE FROM device_snapshot WHERE device_key=?1 AND state_rev<?2",params![key,rev])?;
                t.execute("DELETE FROM device_policy WHERE device=?1",[key])?;
            }else{
                if item.get("deleted").is_some(){return Err(rusqlite::Error::InvalidQuery);}
                t.execute("INSERT INTO device_snapshot VALUES(?1,?2,?3) ON CONFLICT(device_key) DO UPDATE SET state_rev=excluded.state_rev,payload=excluded.payload WHERE excluded.state_rev>device_snapshot.state_rev",
                    params![key,rev,item.to_string()])?;
            }
            previous=rev;
        }
        t.execute("UPDATE sync_meta SET state_cursor=?1 WHERE id=1",[next])?;
        t.commit()
    }
    pub fn device_page(&self,limit:u32,offset:u32)->rusqlite::Result<Vec<String>>{
        let mut stmt=self.0.prepare("SELECT payload FROM device_snapshot ORDER BY device_key LIMIT ?1 OFFSET ?2")?;
        let rows=stmt.query_map(params![limit.min(200),offset],|r|r.get(0))?;
        rows.collect()
    }

    /// Local policy cache only; caller must validate policy revision/authorship.
    pub fn app_allowed(&self, device: &str, package: &str) -> rusqlite::Result<bool> {
        self.0.query_row("SELECT COALESCE((SELECT allowed FROM device_policy WHERE device=?1 AND package=?2),(SELECT allowed FROM global_policy WHERE package=?2),0)",params![device,package],|r|r.get(0))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn deletion_marker_removes_projection_but_keeps_revision_cursor(){
        let mut db=super::Store::open(":memory:").unwrap();let key="a".repeat(64);
        let before=serde_json::json!({"device_key":key,"state_rev":1,"serial":"TEST"});
        db.save_device_page(0,1,&[before]).unwrap();
        let marker=serde_json::json!({"device_key":key,"state_rev":2,"deleted":true});
        db.save_device_page(1,2,&[marker.clone()]).unwrap();
        assert!(db.device_page(100,0).unwrap().is_empty());assert_eq!(db.state_cursor().unwrap(),2);
        assert!(db.save_device_page(2,3,&[marker]).is_err());
        let invalid=serde_json::json!({"device_key":key,"state_rev":3,"deleted":true,"serial":"OLD"});
        assert!(db.save_device_page(2,3,&[invalid]).is_err());
        let next=serde_json::json!({"device_key":key,"state_rev":3,"serial":"TEST"});
        db.save_device_page(2,3,&[next]).unwrap();assert_eq!(db.device_page(100,0).unwrap().len(),1);
    }
    use super::*;
    #[test]
    fn loan_and_replay() {
        let mut db=Store::open(":memory:").unwrap();
        let mut e=LoanEvent{id:"event1",device:"test-device",revision:1,session:"s1",employee:"NV001",name:"Synthetic",contractor:"Test",at:100,returned:false,returned_by:""};
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Applied);
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Duplicate);
        e.employee="NV002";
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Conflict);
        e.employee="NV001";e.id="event2";e.revision=3;e.returned=true;e.at=200;
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Gap);
        e.revision=2;
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Applied);
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Duplicate);
        e.id="event3";e.revision=3;e.returned=false;e.session="s2";e.at=300;
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Applied);
        e.id="event4";e.revision=4;e.session="s3";
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Conflict);
        assert_eq!(db.0.query_row("SELECT count(*) FROM loan_history",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    }
    #[test]
    fn history_bootstrap_roundtrip_and_rollback(){
        let mut db=Store::open(":memory:").unwrap();
        let e=LoanEvent{id:"e1",device:"d1",revision:1,session:"s1",employee:"NV001",name:"Synthetic",contractor:"Test",at:100,returned:false,returned_by:""};
        assert_eq!(db.apply_loan(&e).unwrap(),Apply::Applied);
        assert!(db.export_history().is_err());
        db.advance_history_cursor(0,1).unwrap();
        let backup=db.export_history().unwrap();
        let mut target=Store::open(":memory:").unwrap();
        let mut broken=backup.clone();broken["events"][0]["revision"]=serde_json::json!(2);
        assert!(target.import_history(&broken).is_err());
        assert_eq!(target.history_cursor().unwrap(),0);
        target.import_history(&backup).unwrap();
        assert_eq!(target.history_cursor().unwrap(),1);
        assert_eq!(target.apply_loan(&e).unwrap(),Apply::Duplicate);
        assert!(target.import_history(&backup).is_err());
    }
    #[test]
    fn snapshot_cursor_atomicity() {
        let mut db=Store::open(":memory:").unwrap();
        let a=serde_json::json!({"device_key":"a".repeat(64),"state_rev":1,"serial":"SYNTHETIC"});
        assert!(db.save_device_page(0,1,&[a.clone()]).is_ok());
        assert_eq!(db.state_cursor().unwrap(),1);
        assert_eq!(db.device_page(100,0).unwrap().len(),1);
        let invalid=serde_json::json!({"device_key":"b".repeat(64),"state_rev":2,"credential_hash":"secret"});
        assert!(db.save_device_page(1,2,&[invalid]).is_err());
        assert_eq!(db.state_cursor().unwrap(),1);
        assert!(db.save_device_page(0,2,&[]).is_err());
        assert!(db.save_device_page(1,2,&[]).is_ok());
    }
    #[test]
    fn restored_serial_reuses_snapshot_identity_and_history(){
        let mut db=Store::open(":memory:").unwrap();
        let key="a".repeat(64);
        let before=serde_json::json!({"device_key":key,"state_rev":1,"serial":"MT90-TEST","session":"s1"});
        db.save_device_page(0,1,&[before]).unwrap();
        let event=LoanEvent{id:"borrow1",device:&key,revision:1,session:"s1",employee:"NV001",name:"Synthetic",contractor:"Test",at:100,returned:false,returned_by:""};
        db.apply_loan(&event).unwrap();
        let after=serde_json::json!({"device_key":key,"state_rev":2,"serial":"MT90-TEST","session":"s1","lock_until_ms":500});
        db.save_device_page(1,2,&[after]).unwrap();
        let rows=db.device_page(100,0).unwrap();assert_eq!(rows.len(),1);
        let v:serde_json::Value=serde_json::from_str(&rows[0]).unwrap();assert_eq!(v["session"],"s1");assert_eq!(v["lock_until_ms"],500);
        assert_eq!(db.apply_loan(&event).unwrap(),Apply::Duplicate);
    }
    #[test]
    fn outbox_and_policy() {
        let db=Store::open(":memory:").unwrap();
        assert!(db.enqueue("e1",b"first").unwrap());
        assert!(db.enqueue("e1",b"first").unwrap());
        assert!(!db.enqueue("e1",b"different").unwrap());
        assert!(db.enqueue("e2",b"second").unwrap());
        assert_eq!(db.pending(100).unwrap(),vec![("e1".into(),b"first".to_vec()),("e2".into(),b"second".to_vec())]);
        db.acknowledge("e1").unwrap();
        assert_eq!(db.pending(100).unwrap().len(),1);
        assert!(!db.app_allowed("d","test.app").unwrap());
        db.0.execute("INSERT INTO global_policy VALUES ('test.app',1)",[]).unwrap();
        assert!(db.app_allowed("d","test.app").unwrap());
        db.0.execute("INSERT INTO device_policy VALUES ('d','test.app',0)",[]).unwrap();
        assert!(!db.app_allowed("d","test.app").unwrap());
        assert!(db.app_allowed("d2","test.app").unwrap());
    }
}

#[cfg(test)]
mod retention_tests{
    use super::*;
    #[test]
    fn retained_gap_does_not_fabricate_ledger(){
        let mut s=Store::open(":memory:").unwrap();
        assert_eq!(s.retain_gap_page(0,20,&[(21,"one".into()),(22,"two".into())]).unwrap(),22);
        assert!(s.history_incomplete().unwrap());
        assert_eq!(s.history_cursor().unwrap(),22);
        assert!(s.export_history().is_err());
        assert!(s.retain_gap_page(22,20,&[(22,"different".into())]).is_err());
        assert!(s.retain_gap_page(22,20,&[(24,"gap".into())]).is_err());
        assert_eq!(s.retain_gap_page(22,20,&[(22,"two".into()),(23,"three".into())]).unwrap(),23);
        assert_eq!(s.0.query_row("SELECT count(*) FROM inbox",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }

    #[test]
    fn durable_delete_batch_recovers_after_crash_without_secrets_or_revision_drift() {
        let dir = std::env::temp_dir().join(format!("spm_batch_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("manager.db");
        let _ = std::fs::remove_file(&db_path);

        let items = vec![
            DurableDeleteItem {
                device: "a".repeat(64),
                serial: "SER-1".into(),
                revision: 11,
                mode: "normal".into(),
                reason: String::new(),
                idempotency_key: "delbatch:b1:aaaa".into(),
                state: "pending".into(),
                detail: String::new(),
            },
            DurableDeleteItem {
                device: "b".repeat(64),
                serial: "SER-2".into(),
                revision: 22,
                mode: "emergency".into(),
                reason: "Lost PDA".into(),
                idempotency_key: "delbatch:b1:bbbb".into(),
                state: "pending".into(),
                detail: String::new(),
            },
        ];

        // Phase 1: Manager persists batch BEFORE mutation, sends item 1, server processes item 1
        // but connection drops / Manager crashes before receiving response!
        {
            let store = Store::open(&db_path).unwrap();
            let res = store.execute_durable_delete_batch("b1", "tamnv2", items.clone(), |item| {
                if item.serial == "SER-1" {
                    // Simulated crash/lost response after server processed item 1
                    Err("lost response".into())
                } else {
                    Ok(serde_json::json!({"deleted": true, "delete_revision": 23}))
                }
            }).unwrap();
            assert_eq!(res.items[0].state, "failed");
            assert_eq!(res.items[1].state, "deleted");
            // Verify raw persisted JSON contains NO otp/proof/token fields
            let raw = String::from_utf8(store.setting(PENDING_DELETE_BATCH_KEY).unwrap().unwrap()).unwrap();
            assert!(!raw.contains("proof"));
            assert!(!raw.contains("token"));
            assert!(!raw.contains("otp"));
        }

        // Phase 2: Manager restarts (fresh Store handle). Must NOT auto-execute; loads persisted batch,
        // and upon explicit OWNER resume, replays ONLY item 1 with EXACT original revision (11) & idempotency_key!
        {
            let store = Store::open(&db_path).unwrap();
            let loaded = store.load_delete_batch().unwrap().expect("batch must survive restart");
            assert_eq!(loaded.batch_id, "b1");
            assert_eq!(loaded.items[0].revision, 11);
            assert_eq!(loaded.items[0].idempotency_key, "delbatch:b1:aaaa");
            assert_eq!(loaded.items[1].state, "deleted");

            let mut replayed = Vec::new();
            let resumed = store.execute_durable_delete_batch("b1", "tamnv2", Vec::new(), |item| {
                replayed.push((item.serial.clone(), item.revision, item.idempotency_key.clone()));
                // Server returns idempotent cached reply for item 1
                Ok(serde_json::json!({"pending": true, "revision": 12}))
            }).unwrap();
            assert_eq!(replayed, vec![("SER-1".into(), 11, "delbatch:b1:aaaa".into())]);
            assert_eq!(resumed.items[0].state, "pending_ack");
            assert_eq!(resumed.items[1].state, "deleted");
            assert!(store.load_delete_batch().unwrap().is_none(), "cleared once all items terminal");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_force_return_batch_recovers_after_lost_response_and_never_substitutes_session() {
        let dir = std::env::temp_dir().join(format!("supra-fr-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mgr.db");

        let items = vec![
            DurableForceReturnItem {
                device_key: "a".repeat(64),
                serial: "PDA-A".into(),
                employee: "NV001".into(),
                expected_loan_session_id: "sess-x".into(),
                expected_loan_rev: 3,
                expected_revision: 11,
                idempotency_key: "fr:batch1:aaaaaaaaaaaaaaaa".into(),
                state: "pending".into(),
                detail: String::new(),
            },
            DurableForceReturnItem {
                device_key: "b".repeat(64),
                serial: "PDA-B".into(),
                employee: "NV002".into(),
                expected_loan_session_id: "sess-y".into(),
                expected_loan_rev: 5,
                expected_revision: 22,
                idempotency_key: "fr:batch1:bbbbbbbbbbbbbbbb".into(),
                state: "pending".into(),
                detail: String::new(),
            },
            DurableForceReturnItem {
                device_key: "c".repeat(64),
                serial: "PDA-C".into(),
                employee: "NV003".into(),
                expected_loan_session_id: "sess-z".into(),
                expected_loan_rev: 7,
                expected_revision: 33,
                idempotency_key: "fr:batch1:cccccccccccccccc".into(),
                state: "pending".into(),
                detail: String::new(),
            },
        ];

        // Phase 1: item A loses response (network error), item B succeeds, item C hits 409 PDA_STATE_CHANGED
        {
            let store = Store::open(&db_path).unwrap();
            let res = store.execute_durable_force_return_batch("batch1", "mgr1", "PDA mất mạng", items.clone(), |item| {
                match item.serial.as_str() {
                    "PDA-A" => Err("network timeout".into()),
                    "PDA-B" => Ok(serde_json::json!({"returned": true, "server_closed": true, "loan_rev": 6})),
                    _ => Err("PDA_STATE_CHANGED".into()),
                }
            }).unwrap();
            assert_eq!(res.items[0].state, "failed");
            assert_eq!(res.items[1].state, "returned");
            assert_eq!(res.items[2].state, "stale");
            let raw = String::from_utf8(store.setting(PENDING_FORCE_RETURN_BATCH_KEY).unwrap().unwrap()).unwrap();
            assert!(!raw.contains("token"));
            assert!(!raw.contains("secret"));
        }

        // Phase 2: Restart -> batch survives without auto-execution; resume skips B and replays A & C with EXACT original session/revs/idem
        {
            let store = Store::open(&db_path).unwrap();
            let loaded = store.load_force_return_batch().unwrap().expect("batch must survive restart");
            assert_eq!(loaded.batch_id, "batch1");
            assert_eq!(loaded.items[0].expected_loan_session_id, "sess-x");
            assert_eq!(loaded.items[0].expected_loan_rev, 3);
            assert_eq!(loaded.items[0].expected_revision, 11);
            assert_eq!(loaded.items[1].state, "returned");

            let mut sent = Vec::new();
            let resumed = store.execute_durable_force_return_batch("batch1", "mgr1", "PDA mất mạng", Vec::new(), |item| {
                sent.push((item.serial.clone(), item.expected_loan_session_id.clone(), item.expected_loan_rev, item.expected_revision, item.idempotency_key.clone()));
                Ok(serde_json::json!({"returned": true, "server_closed": true, "loan_rev": item.expected_loan_rev + 1}))
            }).unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0], ("PDA-A".into(), "sess-x".into(), 3, 11, "fr:batch1:aaaaaaaaaaaaaaaa".into()));
            assert_eq!(sent[1], ("PDA-C".into(), "sess-z".into(), 7, 33, "fr:batch1:cccccccccccccccc".into()));
            assert!(resumed.items.iter().all(|i| i.state == "returned"));
            assert!(store.load_force_return_batch().unwrap().is_none(), "cleared once all returned");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
