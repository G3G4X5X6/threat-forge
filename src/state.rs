use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::db::DbPool;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::sync::broadcast;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};
use crate::integrations::IssueClient;
use crate::jobs::JobHub;
use crate::storage::LocalStorage;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresenceEvent {
    pub model_id: String,
    pub user_id: String,
    pub display_name: String,
    pub action: String,
    pub selection: Option<String>,
    pub at: String,
}

#[derive(Clone)]
pub struct PresenceHub {
    tx: broadcast::Sender<PresenceEvent>,
    /// model_id -> (user_id -> last event)
    roster: Arc<Mutex<HashMap<String, HashMap<String, PresenceEvent>>>>,
}

impl Default for PresenceHub {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            tx,
            roster: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl PresenceHub {
    pub fn subscribe(&self) -> broadcast::Receiver<PresenceEvent> {
        self.tx.subscribe()
    }

    pub fn heartbeat(&self, event: PresenceEvent) {
        {
            let mut roster = self.roster.lock();
            let model = roster.entry(event.model_id.clone()).or_default();
            if event.action == "leave" {
                model.remove(&event.user_id);
            } else {
                model.insert(event.user_id.clone(), event.clone());
            }
        }
        let _ = self.tx.send(event);
    }

    pub fn roster_for(&self, model_id: &str) -> Vec<PresenceEvent> {
        let roster = self.roster.lock();
        roster
            .get(model_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: DbPool,
    pub config: AppConfig,
    pub jobs: JobHub,
    pub presence: PresenceHub,
    pub storage: LocalStorage,
    pub limiter: Arc<LoginLimiter>,
    pub issue_client: IssueClient,
}

impl AppState {
    pub fn new(pool: DbPool, config: AppConfig) -> Self {
        let storage = LocalStorage::new(config.data_dir.join("attachments"));
        Self {
            pool,
            config,
            jobs: JobHub::default(),
            presence: PresenceHub::default(),
            storage,
            limiter: Arc::new(LoginLimiter::default()),
            issue_client: IssueClient::default(),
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
