use deadpool_redis::{Pool, redis::AsyncCommands, redis::cmd};
use std::time::Duration;

/// Shortest time a lock is held, whatever the credential says.
pub const DEFAULT_LOCK_DURATION: Duration = Duration::from_secs(3600);

use sha2::{Digest, Sha256};

// Service that implements the "write once" functionality
// This service uses Redis to track resource uris that have been successfully
// accessed, preventing multiple accesses to the same resource. This is especially
// useful for temporary URLs that should only be valid for a single use.

#[derive(Clone)]
pub struct WriteOnceService {
    pool: Pool,
}

impl WriteOnceService {
    pub fn new(pool: Pool) -> Self {
        WriteOnceService { pool }
    }

    pub fn hash_key(path: &str) -> String {
        format!("locks:{}", hex::encode(Sha256::digest(path.as_bytes())))
    }
    /// Takes the lock for `duration`, or reports that it is already held.
    pub async fn lock(&self, path: &str, duration: Duration) -> Result<bool, String> {
        let key = Self::hash_key(path);
        let mut conn = self.get_redis_connection().await?;

        let result: Option<String> = cmd("SET")
            .arg(&key)
            .arg("true")
            .arg("EX")
            .arg(ttl_seconds(duration))
            .arg("NX")
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        let already_exists = result.is_none(); // If None, key already exists
        Ok(!already_exists)
    }

    pub async fn unlock(&self, path: &str) -> Result<(), String> {
        self.get_redis_connection()
            .await?
            .del(Self::hash_key(path))
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_redis_connection(&self) -> Result<deadpool_redis::Connection, String> {
        self.pool
            .get()
            .await
            .map_err(|e| format!("Failed to get Redis connection: {}", e))
    }
}

/// Redis counts a lock in whole seconds: rounded up, at least one.
fn ttl_seconds(duration: Duration) -> u64 {
    let started_second = u64::from(duration.subsec_nanos() > 0);
    (duration.as_secs() + started_second).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_never_ends_before_the_duration_asked() {
        assert_eq!(ttl_seconds(Duration::from_secs(3600)), 3600);
        assert_eq!(ttl_seconds(Duration::from_millis(3_600_001)), 3601);
        assert_eq!(ttl_seconds(Duration::from_millis(999)), 1);
        assert_eq!(ttl_seconds(Duration::ZERO), 1);
    }
}
