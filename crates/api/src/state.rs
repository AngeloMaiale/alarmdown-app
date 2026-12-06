use std::{sync::Arc, time::Duration};

use sqlx::PgPool;

use crate::{
    alerts::AlertEventPublisher,
    security::{crypto::ChannelSecretCipher, jwt::JwtService},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Estado compartido de la aplicación accesible desde los handlers de `api`.
#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub redis: redis::Client,
    pub jwt: Arc<JwtService>,
    pub refresh_token_ttl_secs: i64,
    pub allow_private_monitor_targets: bool,
    pub channel_cipher: Arc<ChannelSecretCipher>,
    pub alert_publisher: Arc<dyn AlertEventPublisher>,
}

impl AppState {
    /// Construye una nueva instancia de `AppState`.
    pub fn new(
        db: PgPool,
        redis: redis::Client,
        jwt: Arc<JwtService>,
        refresh_token_ttl_secs: i64,
        allow_private_monitor_targets: bool,
        channel_cipher: Arc<ChannelSecretCipher>,
        alert_publisher: Arc<dyn AlertEventPublisher>,
    ) -> Self {
        Self {
            db,
            redis,
            jwt,
            refresh_token_ttl_secs,
            allow_private_monitor_targets,
            channel_cipher,
            alert_publisher,
        }
    }

    /// Verifica conectividad básica con PostgreSQL (`SELECT 1`).
    pub async fn check_postgres(&self) -> bool {
        let query = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&self.db);
        match tokio::time::timeout(PROBE_TIMEOUT, query).await {
            Ok(Ok(_)) => true,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "postgres readiness probe failed");
                false
            }
            Err(_) => {
                tracing::warn!("postgres readiness probe timed out");
                false
            }
        }
    }

    /// Verifica conectividad básica con Redis (`PING`).
    pub async fn check_redis(&self) -> bool {
        let probe = async {
            let mut conn = self.redis.get_multiplexed_async_connection().await?;
            let pong: String = redis::cmd("PING").query_async(&mut conn).await?;
            Ok::<bool, redis::RedisError>(pong.eq_ignore_ascii_case("PONG"))
        };

        match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
            Ok(Ok(ok)) => ok,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "redis readiness probe failed");
                false
            }
            Err(_) => {
                tracing::warn!("redis readiness probe timed out");
                false
            }
        }
    }
}
