use base64::{Engine as _, engine::general_purpose::STANDARD};
use thiserror::Error;

const DEFAULT_ACCESS_TOKEN_TTL_SECS: i64 = 900;
const DEFAULT_REFRESH_TOKEN_TTL_SECS: i64 = 604_800;

/// Configuración de arranque del servicio `api`.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub redis_url: String,
    pub jwt_private_key_pem: String,
    pub jwt_public_key_pem: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub allow_private_monitor_targets: bool,
    pub channel_encryption_key: [u8; 32],
    pub sqs_alert_events_url: Option<String>,
    pub aws_endpoint_url: Option<String>,
    pub json_logs: bool,
}

/// Errores de validación al leer variables de entorno de `api`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingVar(&'static str),
    #[error("invalid API_PORT value: {0}")]
    InvalidPort(#[from] std::num::ParseIntError),
    #[error("invalid positive integer for {0}")]
    InvalidTtl(&'static str),
    #[error("invalid CHANNEL_ENCRYPTION_KEY: expected 64-char hex or 32-byte base64")]
    InvalidEncryptionKey,
}

impl ApiConfig {
    /// Carga la configuración desde variables de entorno estándar.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let host = lookup("API_HOST")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "0.0.0.0".to_string());

        let port = match lookup("API_PORT").filter(|v| !v.trim().is_empty()) {
            Some(raw) => raw.parse::<u16>()?,
            None => 8080,
        };

        let database_url = required_var(&lookup, "DATABASE_URL")?;
        let redis_url = required_var(&lookup, "REDIS_URL")?;
        let jwt_private_key_pem = required_var(&lookup, "JWT_PRIVATE_KEY_PEM")?;
        let jwt_public_key_pem = required_var(&lookup, "JWT_PUBLIC_KEY_PEM")?;
        let raw_enc_key = required_var(&lookup, "CHANNEL_ENCRYPTION_KEY")?;
        let channel_encryption_key = parse_encryption_key(&raw_enc_key)?;

        let access_token_ttl_secs = parse_positive_i64(
            &lookup,
            "ACCESS_TOKEN_TTL_SECS",
            DEFAULT_ACCESS_TOKEN_TTL_SECS,
        )?;
        let refresh_token_ttl_secs = parse_positive_i64(
            &lookup,
            "REFRESH_TOKEN_TTL_SECS",
            DEFAULT_REFRESH_TOKEN_TTL_SECS,
        )?;

        let allow_private_monitor_targets = lookup("ALLOW_PRIVATE_MONITOR_TARGETS")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let sqs_alert_events_url = lookup("SQS_ALERT_EVENTS_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let aws_endpoint_url = lookup("AWS_ENDPOINT_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let json_logs = lookup("LOG_FORMAT")
            .map(|v| v.eq_ignore_ascii_case("json"))
            .unwrap_or(false);

        Ok(Self {
            host,
            port,
            database_url,
            redis_url,
            jwt_private_key_pem,
            jwt_public_key_pem,
            access_token_ttl_secs,
            refresh_token_ttl_secs,
            allow_private_monitor_targets,
            channel_encryption_key,
            sqs_alert_events_url,
            aws_endpoint_url,
            json_logs,
        })
    }

    /// Devuelve la dirección `host:port` para enlazar el servidor TCP.
    pub fn socket_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

fn required_var<F>(lookup: &F, name: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(name)
        .filter(|v| !v.trim().is_empty())
        .ok_or(ConfigError::MissingVar(name))
}

fn parse_positive_i64<F>(lookup: &F, name: &'static str, default: i64) -> Result<i64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name).filter(|v| !v.trim().is_empty()) {
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| ConfigError::InvalidTtl(name))?;
            if parsed <= 0 {
                return Err(ConfigError::InvalidTtl(name));
            }
            Ok(parsed)
        }
        None => Ok(default),
    }
}

fn parse_encryption_key(raw: &str) -> Result<[u8; 32], ConfigError> {
    let trimmed = raw.trim();
    if trimmed.len() == 64
        && let Ok(bytes) = hex::decode(trimmed)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return Ok(arr);
    }
    if let Ok(bytes) = STANDARD.decode(trimmed)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return Ok(arr);
    }
    Err(ConfigError::InvalidEncryptionKey)
}
