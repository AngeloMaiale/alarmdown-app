mod crypto;
mod deliver;

use std::time::Duration;

use aws_config::BehaviorVersion;
use domain::{AlertChannelType, AlertEventPayload, AlertType, EventEnvelope};
use serde_json::Value;
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use tracing_subscriber::{EnvFilter, fmt};
use uuid::Uuid;

use crate::{
    crypto::SecretDecryptor,
    deliver::{deliver_email_ses, deliver_telegram, deliver_webhook},
};

const COOLDOWN_TTL_SECS: i64 = 300;
const CHANNEL_SENT_TTL_SECS: i64 = 3600;

struct ChannelTarget {
    id: Uuid,
    channel_type: AlertChannelType,
    config: Value,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    init_tracing();

    let database_url = required_env("DATABASE_URL")?;
    let redis_url = required_env("REDIS_URL")?;
    let alert_events_url = required_env("SQS_ALERT_EVENTS_URL")?;
    let enc_key_raw = required_env("CHANNEL_ENCRYPTION_KEY")?;
    let decryptor = SecretDecryptor::from_env_str(&enc_key_raw)?;

    let ses_from_email = std::env::var("SES_FROM_EMAIL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "alerts@alarmdown.local".to_string());
    let fallback_telegram_token = std::env::var("TELEGRAM_BOT_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let telegram_api_base = std::env::var("TELEGRAM_API_BASE_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://api.telegram.org".to_string());
    let aws_endpoint_url = std::env::var("AWS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let db = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await?;
    let redis_client = redis::Client::open(redis_url.as_str())?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let mut sqs_cfg = aws_sdk_sqs::config::Builder::from(&sdk_config);
    let mut ses_cfg = aws_sdk_sesv2::config::Builder::from(&sdk_config);
    if let Some(endpoint) = aws_endpoint_url {
        sqs_cfg = sqs_cfg.endpoint_url(&endpoint);
        ses_cfg = ses_cfg.endpoint_url(&endpoint);
    }
    let sqs = aws_sdk_sqs::Client::from_conf(sqs_cfg.build());
    let ses = aws_sdk_sesv2::Client::from_conf(ses_cfg.build());

    tracing::info!(
        alert_events_url = %alert_events_url,
        "alarmdown-alert-dispatcher started"
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let receive_fut = sqs
            .receive_message()
            .queue_url(&alert_events_url)
            .max_number_of_messages(10)
            .wait_time_seconds(20)
            .send();

        let output = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("alert-dispatcher shutting down");
                break;
            }
            res = receive_fut => {
                match res {
                    Ok(out) => out,
                    Err(err) => {
                        tracing::error!(error = %err, "SQS receive_message failed on alert-events");
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                }
            }
        };

        for msg in output.messages.unwrap_or_default() {
            let Some(body) = msg.body else {
                continue;
            };
            let receipt = msg.receipt_handle;

            let envelope: EventEnvelope<AlertEventPayload> = match serde_json::from_str(&body) {
                Ok(env) => env,
                Err(err) => {
                    tracing::error!(error = %err, "malformed AlertEventPayload message");
                    continue;
                }
            };

            let all_ok = match handle_alert_event(
                &db,
                &redis_client,
                &http,
                &ses,
                &decryptor,
                &ses_from_email,
                fallback_telegram_token.as_deref(),
                &telegram_api_base,
                &envelope,
            )
            .await
            {
                Ok(done) => done,
                Err(err) => {
                    tracing::error!(error = %err, event_id = %envelope.event_id, "failed handling alert event");
                    false
                }
            };

            if all_ok
                && let Some(handle) = receipt
                && let Err(err) = sqs
                    .delete_message()
                    .queue_url(&alert_events_url)
                    .receipt_handle(handle)
                    .send()
                    .await
            {
                tracing::warn!(error = %err, "failed deleting message from alert-events");
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_alert_event(
    db: &PgPool,
    redis_client: &redis::Client,
    http: &reqwest::Client,
    ses: &aws_sdk_sesv2::Client,
    decryptor: &SecretDecryptor,
    ses_from_email: &str,
    fallback_telegram_token: Option<&str>,
    telegram_api_base: &str,
    envelope: &EventEnvelope<AlertEventPayload>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let alert = &envelope.payload;

    if alert.monitor_id != Uuid::nil() {
        let allowed = acquire_or_match_cooldown(
            redis_client,
            alert.monitor_id,
            alert.alert_type,
            envelope.event_id,
        )
        .await?;

        if !allowed {
            tracing::info!(
                monitor_id = %alert.monitor_id,
                alert_type = ?alert.alert_type,
                "cooldown active; dropping alert silently"
            );
            return Ok(true);
        }
    }

    let targets = fetch_target_channels(db, alert, &envelope.trace_id).await?;
    if targets.is_empty() {
        tracing::debug!(monitor_id = %alert.monitor_id, "no enabled alert channels for alert event");
        return Ok(true);
    }

    let mut any_failed = false;

    for target in targets {
        if is_channel_already_sent(redis_client, envelope.event_id, target.id).await? {
            continue;
        }

        let result = match target.channel_type {
            AlertChannelType::Telegram => {
                let chat_id = target
                    .config
                    .get("chat_id")
                    .and_then(Value::as_str)
                    .ok_or("missing telegram chat_id")?;
                let raw_token = target
                    .config
                    .get("bot_token")
                    .and_then(Value::as_str)
                    .or(fallback_telegram_token)
                    .ok_or("missing telegram bot_token")?;
                let bot_token = decryptor.decrypt_if_needed(raw_token)?;
                deliver_telegram(http, telegram_api_base, &bot_token, chat_id, alert).await
            }
            AlertChannelType::Email => {
                let to_email = target
                    .config
                    .get("to")
                    .and_then(Value::as_str)
                    .ok_or("missing email 'to'")?;
                deliver_email_ses(ses, ses_from_email, to_email, alert).await
            }
            AlertChannelType::Webhook => {
                let url = target
                    .config
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or("missing webhook url")?;
                let raw_secret = target
                    .config
                    .get("signing_secret")
                    .and_then(Value::as_str)
                    .ok_or("missing webhook signing_secret")?;
                let signing_secret = decryptor.decrypt_if_needed(raw_secret)?;
                deliver_webhook(http, url, &signing_secret, alert).await
            }
        };

        match result {
            Ok(()) => {
                mark_channel_sent(redis_client, envelope.event_id, target.id).await?;
                tracing::info!(
                    event_id = %envelope.event_id,
                    channel_id = %target.id,
                    channel_type = ?target.channel_type,
                    "delivered alert notification"
                );
            }
            Err(err) => {
                any_failed = true;
                tracing::error!(
                    event_id = %envelope.event_id,
                    channel_id = %target.id,
                    error = %err,
                    "alert channel delivery failed"
                );
            }
        }
    }

    Ok(!any_failed)
}

async fn acquire_or_match_cooldown(
    redis_client: &redis::Client,
    monitor_id: Uuid,
    alert_type: AlertType,
    event_id: Uuid,
) -> Result<bool, redis::RedisError> {
    let type_label = match alert_type {
        AlertType::Up => "UP",
        AlertType::Degraded => "DEGRADED",
        AlertType::Down => "DOWN",
    };
    let key = format!("cooldown:{monitor_id}:{type_label}");
    let event_str = event_id.to_string();

    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let set_res: Option<String> = redis::cmd("SET")
        .arg(&key)
        .arg(&event_str)
        .arg("NX")
        .arg("EX")
        .arg(COOLDOWN_TTL_SECS)
        .query_async(&mut conn)
        .await?;

    if set_res.as_deref() == Some("OK") {
        return Ok(true);
    }

    let existing: Option<String> = redis::cmd("GET").arg(&key).query_async(&mut conn).await?;
    Ok(existing.as_deref() == Some(event_str.as_str()))
}

async fn is_channel_already_sent(
    redis_client: &redis::Client,
    event_id: Uuid,
    channel_id: Uuid,
) -> Result<bool, redis::RedisError> {
    let key = format!("alert_sent:{event_id}:{channel_id}");
    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let exists: i32 = redis::cmd("EXISTS")
        .arg(&key)
        .query_async(&mut conn)
        .await?;
    Ok(exists == 1)
}

async fn mark_channel_sent(
    redis_client: &redis::Client,
    event_id: Uuid,
    channel_id: Uuid,
) -> Result<(), redis::RedisError> {
    let key = format!("alert_sent:{event_id}:{channel_id}");
    let mut conn = redis_client.get_multiplexed_async_connection().await?;
    let _: String = redis::cmd("SET")
        .arg(&key)
        .arg("1")
        .arg("EX")
        .arg(CHANNEL_SENT_TTL_SECS)
        .query_async(&mut conn)
        .await?;
    Ok(())
}

async fn fetch_target_channels(
    db: &PgPool,
    alert: &AlertEventPayload,
    trace_id: &str,
) -> Result<Vec<ChannelTarget>, Box<dyn std::error::Error + Send + Sync>> {
    if alert.monitor_id == Uuid::nil()
        && let Some(raw_id) = trace_id.strip_prefix("test-channel-")
        && let Ok(channel_id) = Uuid::parse_str(raw_id)
    {
        let row = sqlx::query(
            "SELECT id, channel_type::text AS channel_type, config
             FROM alert_channels
             WHERE id = $1 AND organization_id = $2 AND is_enabled = TRUE",
        )
        .bind(channel_id)
        .bind(alert.organization_id)
        .fetch_optional(db)
        .await?;

        return match row {
            Some(r) => Ok(vec![ChannelTarget {
                id: r.try_get("id")?,
                channel_type: r.try_get::<String, _>("channel_type")?.parse()?,
                config: r.try_get("config")?,
            }]),
            None => Ok(Vec::new()),
        };
    }

    let notify_all: Option<bool> = sqlx::query_scalar(
        "SELECT notify_all_channels FROM monitors WHERE id = $1 AND organization_id = $2",
    )
    .bind(alert.monitor_id)
    .bind(alert.organization_id)
    .fetch_optional(db)
    .await?;

    let Some(notify_all) = notify_all else {
        return Ok(Vec::new());
    };

    let rows = if notify_all {
        sqlx::query(
            "SELECT id, channel_type::text AS channel_type, config
             FROM alert_channels
             WHERE organization_id = $1 AND is_enabled = TRUE",
        )
        .bind(alert.organization_id)
        .fetch_all(db)
        .await?
    } else {
        sqlx::query(
            "SELECT ac.id, ac.channel_type::text AS channel_type, ac.config
             FROM monitor_alert_channels mac
             JOIN alert_channels ac ON ac.id = mac.alert_channel_id
             WHERE mac.monitor_id = $1 AND ac.organization_id = $2 AND ac.is_enabled = TRUE",
        )
        .bind(alert.monitor_id)
        .bind(alert.organization_id)
        .fetch_all(db)
        .await?
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(ChannelTarget {
            id: r.try_get("id")?,
            channel_type: r.try_get::<String, _>("channel_type")?.parse()?,
            config: r.try_get("config")?,
        });
    }
    Ok(out)
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing required environment variable: {name}"))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,alert_dispatcher=debug"));
    fmt().with_env_filter(filter).init();
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
