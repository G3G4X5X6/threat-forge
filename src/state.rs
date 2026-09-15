use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sqlx::SqlitePool;
use std::collections::HashMap;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};
use crate::jobs::JobHub;
use crate::storage::LocalStorage;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: AppConfig,
    pub jobs: JobHub,
    pub storage: LocalStorage,
    pub limiter: Arc<LoginLimiter>,
}

impl AppState {
    pub fn new(pool: SqlitePool, config: AppConfig) -> Self {
        let storage = LocalStorage::new(config.data_dir.join("attachments"));
        Self {
            pool,
            config,
            jobs: JobHub::default(),
            storage,
            limiter: Arc::new(LoginLimiter::default()),
        }
    }
}

#[derive(Default)]
pub struct LoginLimiter {
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
}

impl LoginLimiter {
    pub fn check(&self, key: &str) -> AppResult<()> {
        let mut map = self.attempts.lock();
        let now = Instant::now();
        let window = Duration::from_secs(15 * 60);
        let entries = map.entry(key.to_string()).or_default();
        entries.retain(|t| now.duration_since(*t) < window);
        if entries.len() >= 8 {
            return Err(AppError::RateLimited);
        }
        entries.push(now);
        Ok(())
    }

    pub fn clear(&self, key: &str) {
        self.attempts.lock().remove(key);
    }
}
