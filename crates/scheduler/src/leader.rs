use redis::Script;
use uuid::Uuid;

pub const LEADER_KEY: &str = "scheduler:leader";
pub const LEASE_TTL_SECS: i64 = 15;
pub const RENEW_INTERVAL_SECS: u64 = 5;

const RENEW_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
else
    return 0
end
"#;

const RELEASE_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"#;

/// Gestor de Leader Election en Redis mediante lease atómico y token único por instancia.
pub struct RedisLeaderElector {
    client: redis::Client,
    token: String,
}

impl RedisLeaderElector {
    /// Crea un elector con un token único para esta réplica de `scheduler`.
    pub fn new(client: redis::Client) -> Self {
        Self {
            client,
            token: Uuid::new_v4().to_string(),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Intenta adquirir el lease de líder (`SET scheduler:leader <token> NX EX 15`).
    pub async fn try_acquire(&self) -> Result<bool, redis::RedisError> {
        let mut conn = self.client.get_multiplexed_async_connection().await?;
        let res: Option<String> = redis::cmd("SET")
            .arg(LEADER_KEY)
            .arg(&self.token)
            .arg("NX")
            .arg("EX")
            .arg(LEASE_TTL_SECS)
            .query_async(&mut conn)
            .await?;
        Ok(res.as_deref() == Some("OK"))
    }

    /// Renueva el TTL del lease solo si esta instancia sigue siendo la dueña del token.
    pub async fn renew(&self) -> Result<bool, redis::RedisError> {
        let mut conn = self.client.get_multiplexed_async_connection().await?;
        let renewed: i32 = Script::new(RENEW_LUA)
            .key(LEADER_KEY)
            .arg(&self.token)
            .arg(LEASE_TTL_SECS)
            .invoke_async(&mut conn)
            .await?;
        Ok(renewed == 1)
    }

    /// Libera el lease de forma segura al apagar si esta instancia aún lo posee.
    pub async fn release(&self) -> Result<(), redis::RedisError> {
        let mut conn = self.client.get_multiplexed_async_connection().await?;
        let _: i32 = Script::new(RELEASE_LUA)
            .key(LEADER_KEY)
            .arg(&self.token)
            .invoke_async(&mut conn)
            .await?;
        Ok(())
    }
}
