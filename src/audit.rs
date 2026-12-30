//! 守护进程异步记录审计。事件时间在入队时确定，写入失败时将整个批次保留到本地。
//! 归档先持久化再按所选 ID 删除，异常退出最多产生重复归档。
use crate::db::{AuditOutcome, AuditRecord, DbError, DeviceDb, TaskState};
use flate2::{Compression, write::GzEncoder};
use serde::Serialize;
use sqlx::SqlitePool;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

const BATCH: usize = 200;
const QUEUE: usize = 2048;
const RETENTION_SECS: i64 = 90 * 86_400;
const ARCHIVE_BATCH: i64 = 500;

#[derive(Debug, Clone)]
pub(crate) struct Writer {
    tx: mpsc::Sender<Message>,
    dir: PathBuf,
}

#[derive(Debug)]
enum Message {
    Event(Event),
    Flush(oneshot::Sender<()>),
}

#[derive(Debug, Serialize)]
struct Event {
    occurred_at: i64,
    key_id: Option<String>,
    src_ip: String,
    op: String,
    target: Option<String>,
    outcome: &'static str,
    deny_reason: Option<String>,
    duration_ms: Option<i64>,
    detail_json: Option<String>,
}

impl Event {
    fn from_record(occurred_at: i64, r: &AuditRecord<'_>) -> Self {
        let bounded = |s: &str| s.chars().take(4096).collect::<String>();
        Self {
            occurred_at,
            key_id: r.key_id.map(bounded),
            src_ip: bounded(r.src_ip),
            op: bounded(r.op),
            target: r.target.map(bounded),
            outcome: r.outcome.as_str(),
            deny_reason: r.deny_reason.map(bounded),
            duration_ms: r.duration_ms,
            detail_json: r.detail_json.map(|s| {
                if s.len() <= 16 * 1024 {
                    s.to_string()
                } else {
                    r#"{"truncated":true}"#.to_string()
                }
            }),
        }
    }
}

fn file_error(e: impl std::fmt::Display) -> DbError {
    DbError::Path(format!("审计文件写入失败: {e}"))
}

fn persist(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.symlink_metadata()?.is_dir() => {}
        Err(e) => return Err(e),
    }
    let temp = dir.join(format!(".{name}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&temp)?;
    let res = (|| {
        write(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, dir.join(name))?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(temp);
    }
    res
}

async fn fallback(dir: PathBuf, events: Vec<Event>) -> Result<(), DbError> {
    tokio::task::spawn_blocking(move || {
        let name = format!(
            "fallback-{}-{}.jsonl",
            events[0].occurred_at,
            uuid::Uuid::new_v4()
        );
        persist(&dir, &name, |out| {
            for event in &events {
                serde_json::to_writer(&mut *out, event)?;
                out.write_all(b"\n")?;
            }
            Ok(())
        })
    })
    .await
    .map_err(file_error)?
    .map_err(file_error)
}

async fn insert(pool: &SqlitePool, events: &[Event]) -> Result<(), sqlx::Error> {
    // 单条多行 INSERT，整批成功或整批回滚，200 × 9 个参数在内置 SQLite 上限内。
    let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "INSERT INTO audit_events(occurred_at,key_id,src_ip,op,target,outcome,deny_reason,duration_ms,detail_json) ",
    );
    query.push_values(events, |mut b, e| {
        b.push_bind(e.occurred_at)
            .push_bind(&e.key_id)
            .push_bind(&e.src_ip)
            .push_bind(&e.op)
            .push_bind(&e.target)
            .push_bind(e.outcome)
            .push_bind(&e.deny_reason)
            .push_bind(e.duration_ms)
            .push_bind(&e.detail_json);
    });
    query.build().execute(pool).await?;
    Ok(())
}

async fn commit(pool: &SqlitePool, dir: &Path, batch: &mut Vec<Event>) {
    if batch.is_empty() {
        return;
    }
    for delay in [0, 50, 200] {
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        match insert(pool, batch).await {
            Ok(()) => {
                batch.clear();
                return;
            }
            Err(e) => tracing::warn!(error=%e,count=batch.len(),"审计批写失败"),
        }
    }
    tracing::error!(dir=%dir.display(),count=batch.len(),"数据库不可用，审计批次转存 JSONL");
    if let Err(e) = fallback(dir.to_owned(), std::mem::take(batch)).await {
        tracing::error!(error=%e,"审计转存也失败，无法持久化该批次");
    }
}

async fn worker(pool: SqlitePool, dir: PathBuf, mut rx: mpsc::Receiver<Message>) {
    let mut batch = Vec::with_capacity(BATCH);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        tokio::select! {
            biased;
            _=tick.tick()=>commit(&pool,&dir,&mut batch).await,
            message=rx.recv()=>match message {
                Some(Message::Event(e))=>{
                    batch.push(e);
                    if batch.len()>=BATCH{commit(&pool,&dir,&mut batch).await;}
                }
                Some(Message::Flush(ack))=>{
                    commit(&pool,&dir,&mut batch).await;
                    let _=ack.send(());
                }
                None=>{commit(&pool,&dir,&mut batch).await;break;}
            }
        }
    }
}

impl DeviceDb {
    fn audit_dir(&self) -> PathBuf {
        self.path().with_file_name("audit")
    }

    /// 在共享 DeviceDb 前启用。直接使用数据库的调用者仍可同步取得事件 ID。
    pub fn enable_audit_writer(&mut self) {
        if self.audit_writer.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let dir = self.audit_dir();
        tokio::spawn(worker(self.pool().clone(), dir.clone(), rx));
        self.audit_writer = Some(Writer { tx, dir });
    }

    pub async fn record_audit(&self, record: &AuditRecord<'_>) -> Result<(), DbError> {
        let Some(w) = &self.audit_writer else {
            return self.write_audit(record).await.map(|_| ());
        };
        let event = Event::from_record(self.clock().now_unix(), record);
        if let Err(e) = w.tx.try_send(Message::Event(event)) {
            tracing::error!("审计队列已满或关闭，转存 JSONL");
            if let Message::Event(event) = e.into_inner() {
                fallback(w.dir.clone(), vec![event]).await?;
            }
        }
        Ok(())
    }

    pub async fn flush_audits(&self) -> Result<(), DbError> {
        if let Some(w) = &self.audit_writer {
            let (tx, rx) = oneshot::channel();
            w.tx.send(Message::Flush(tx)).await.map_err(file_error)?;
            rx.await.map_err(file_error)?;
        }
        Ok(())
    }

    pub(crate) async fn record_task_state(
        &self,
        id: &str,
        kid: &str,
        state: TaskState,
        started: Option<i64>,
    ) {
        let result = match state {
            TaskState::Failed => AuditOutcome::Error,
            _ => AuditOutcome::Ok,
        };
        let op = format!("task.{}", state.api_status());
        let detail = serde_json::json!({"scope":"system","status":state.api_status()}).to_string();
        let mut record = AuditRecord::new("system", &op, result)
            .with_key_id(kid)
            .with_target(id)
            .with_detail(&detail);
        if let Some(t) = started {
            record = record.with_duration_ms(
                self.clock()
                    .now_unix()
                    .saturating_sub(t)
                    .max(0)
                    .saturating_mul(1000),
            );
        }
        if let Err(e) = self.record_audit(&record).await {
            tracing::error!(error=%e,op,"任务状态审计失败");
        }
    }

    pub async fn archive_expired_audits(&self) -> Result<u64, DbError> {
        if self.path() == Path::new(":memory:") {
            return Ok(0);
        }
        let cutoff = self.clock().now_unix().saturating_sub(RETENTION_SECS);
        let mut total = 0;
        loop {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT event_id,json_object('event_id',event_id,'occurred_at',occurred_at,
                  'key_id',key_id,'src_ip',src_ip,'op',op,'target',target,'outcome',outcome,
                  'deny_reason',deny_reason,'duration_ms',duration_ms,'detail_json',detail_json)
                 FROM audit_events WHERE occurred_at < ?1 ORDER BY occurred_at,event_id LIMIT ?2",
            )
            .bind(cutoff)
            .bind(ARCHIVE_BATCH)
            .fetch_all(self.pool())
            .await?;
            if rows.is_empty() {
                break;
            }
            let ids: Vec<_> = rows.iter().map(|r| r.0).collect();
            let dir = self.audit_dir();
            tokio::task::spawn_blocking(move || {
                let name = format!("archive-{cutoff}-{}.jsonl.gz", uuid::Uuid::new_v4());
                persist(&dir, &name, |out| {
                    let mut gz = GzEncoder::new(out, Compression::fast());
                    for (_, line) in rows {
                        writeln!(gz, "{line}")?;
                    }
                    gz.finish()?;
                    Ok(())
                })
            })
            .await
            .map_err(file_error)?
            .map_err(file_error)?;
            let mut remove = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "DELETE FROM audit_events WHERE occurred_at < ",
            );
            remove.push_bind(cutoff).push(" AND event_id IN (");
            let mut group = remove.separated(",");
            for id in ids {
                group.push_bind(id);
            }
            remove.push(")");
            total += remove.build().execute(self.pool()).await?.rows_affected();
        }
        if total > 0 {
            let detail = serde_json::json!({"scope":"system","archived":total}).to_string();
            self.record_audit(
                &AuditRecord::new("system", "log_rotated", AuditOutcome::Ok).with_detail(&detail),
            )
            .await?;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DynClock;
    use std::io::Read;

    async fn db() -> (DeviceDb, PathBuf) {
        let dir = std::env::temp_dir().join(format!("audit-{}", uuid::Uuid::new_v4()));
        let db = DeviceDb::open(dir.join("device.sqlite"), DynClock::system())
            .await
            .unwrap();
        (db, dir)
    }

    #[tokio::test]
    async fn batched_events_survive_shutdown_and_insert_failure() {
        let (mut db, dir) = db().await;
        db.enable_audit_writer();
        let record = AuditRecord::new("127.0.0.1", "test", AuditOutcome::Ok).with_key_id("owner");
        for _ in 0..(BATCH + 1) {
            db.record_audit(&record).await.unwrap();
        }
        db.flush_audits().await.unwrap();
        assert_eq!(db.query_audit(500, None).await.unwrap().len(), BATCH + 1);
        sqlx::query("CREATE TRIGGER test_error BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'test'); END").execute(db.pool()).await.unwrap();
        db.record_audit(&record).await.unwrap();
        db.flush_audits().await.unwrap();
        let path = fs::read_dir(dir.join("audit"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(path.extension().unwrap(), "jsonl");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        let event: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(event["key_id"], "owner");
        assert_eq!(event["op"], "test");
        db.pool().close().await;
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn archive_requires_durable_gzip_before_delete() {
        let (db, dir) = db().await;
        db.write_audit(&AuditRecord::new("127.0.0.1", "recent", AuditOutcome::Ok))
            .await
            .unwrap();
        sqlx::query("INSERT INTO audit_events(occurred_at,op,outcome,detail_json) VALUES (1,'old','error',?1)")
            .bind("含换行\n测试").execute(db.pool()).await.unwrap();
        fs::write(db.audit_dir(), b"busy").unwrap();
        assert!(db.archive_expired_audits().await.is_err());
        assert_eq!(db.query_audit(100, None).await.unwrap().len(), 2);
        fs::remove_file(db.audit_dir()).unwrap();
        assert_eq!(db.archive_expired_audits().await.unwrap(), 1);
        assert_eq!(db.archive_expired_audits().await.unwrap(), 0);
        let archive = fs::read_dir(db.audit_dir())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut text = String::new();
        flate2::read::GzDecoder::new(File::open(archive).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text.lines().count(), 1);
        let event: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(event["detail_json"], "含换行\n测试");
        let remaining = db.query_audit(100, None).await.unwrap();
        assert!(remaining.iter().all(|a| a.op != "old"));
        assert!(remaining.iter().any(|a| a.op == "recent"));
        assert!(remaining.iter().any(|a| a.op == "log_rotated"));
        db.pool().close().await;
        fs::remove_dir_all(dir).unwrap();
    }
}
