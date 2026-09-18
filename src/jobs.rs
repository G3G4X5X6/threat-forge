use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use tokio::sync::broadcast;

use crate::domain::Job;
use crate::error::AppResult;
use crate::ids::{new_id, now};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobEvent {
    pub job_id: String,
    pub status: String,
    pub progress: i64,
    pub message: String,
}

#[derive(Clone)]
pub struct JobHub {
    tx: broadcast::Sender<JobEvent>,
}

impl Default for JobHub {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self { tx }
    }
}

impl JobHub {
    pub fn subscribe(&self) -> broadcast::Receiver<JobEvent> {
        self.tx.subscribe()
    }

    pub fn emit(&self, event: JobEvent) {
        let _ = self.tx.send(event);
    }
}

pub async fn enqueue(
    pool: &SqlitePool,
    organization_id: Option<&str>,
    job_type: &str,
    payload: serde_json::Value,
    created_by: Option<&str>,
) -> AppResult<Job> {
    enqueue_at(pool, organization_id, job_type, payload, created_by, None).await
}

pub async fn enqueue_at(
    pool: &SqlitePool,
    organization_id: Option<&str>,
    job_type: &str,
    payload: serde_json::Value,
    created_by: Option<&str>,
    available_at: Option<&str>,
) -> AppResult<Job> {
    let id = new_id();
    let ts = now();
    let available = available_at.unwrap_or(&ts);
    sqlx::query(
        "INSERT INTO jobs (id, organization_id, type, status, priority, payload_json, progress, attempts, max_attempts, available_at, created_by, created_at, updated_at)
         VALUES (?, ?, ?, 'queued', 0, ?, 0, 0, 3, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(organization_id)
    .bind(job_type)
    .bind(payload.to_string())
    .bind(available)
    .bind(created_by)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    get(pool, &id).await
}

pub async fn get(pool: &SqlitePool, id: &str) -> AppResult<Job> {
    sqlx::query_as::<_, Job>("SELECT * FROM jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| crate::error::AppError::NotFound("job".into()))
}

pub async fn claim(pool: &SqlitePool, worker_id: &str) -> AppResult<Option<Job>> {
    let ts = now();
    let lease = chrono::Utc::now() + chrono::Duration::seconds(30);
    let lease_until = lease.to_rfc3339();
    let result = sqlx::query(
        r#"UPDATE jobs
           SET status = 'running',
               worker_id = ?,
               lease_until = ?,
               attempts = attempts + 1,
               updated_at = ?
           WHERE id = (
             SELECT id FROM jobs
             WHERE (status IN ('pending', 'queued') AND available_at <= ?)
                OR (status = 'running' AND lease_until IS NOT NULL AND lease_until < ?)
             ORDER BY priority DESC, created_at
             LIMIT 1
           )"#,
    )
    .bind(worker_id)
    .bind(&lease_until)
    .bind(&ts)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        return Ok(None);
    }

    let job = sqlx::query_as::<_, Job>(
        "SELECT * FROM jobs WHERE worker_id = ? AND status = 'running' ORDER BY updated_at DESC LIMIT 1",
    )
    .bind(worker_id)
    .fetch_optional(pool)
    .await?;
    Ok(job)
}

pub async fn heartbeat(
    pool: &SqlitePool,
    job_id: &str,
    progress: i64,
    worker_id: &str,
) -> AppResult<()> {
    let ts = now();
    let lease = chrono::Utc::now() + chrono::Duration::seconds(30);
    sqlx::query(
        "UPDATE jobs SET progress = ?, lease_until = ?, updated_at = ? WHERE id = ? AND worker_id = ?",
    )
    .bind(progress)
    .bind(lease.to_rfc3339())
    .bind(ts)
    .bind(job_id)
    .bind(worker_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn succeed(pool: &SqlitePool, job_id: &str, result: serde_json::Value) -> AppResult<()> {
    sqlx::query(
        "UPDATE jobs SET status = 'succeeded', progress = 100, result_json = ?, updated_at = ?, error = NULL WHERE id = ?",
    )
    .bind(result.to_string())
    .bind(now())
    .bind(job_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn fail(pool: &SqlitePool, job_id: &str, error: &str) -> AppResult<()> {
    sqlx::query("UPDATE jobs SET status = 'failed', error = ?, updated_at = ? WHERE id = ?")
        .bind(error)
        .bind(now())
        .bind(job_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn wait_for(
    pool: &SqlitePool,
    job_id: &str,
    timeout: std::time::Duration,
) -> AppResult<Job> {
    let start = std::time::Instant::now();
    loop {
        let job = get(pool, job_id).await?;
        if matches!(job.status.as_str(), "succeeded" | "failed" | "canceled") {
            return Ok(job);
        }
        if start.elapsed() > timeout {
            return Err(crate::error::AppError::Internal(
                "job wait timed out".into(),
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}
