mod leader;

use std::{collections::BTreeMap, time::Duration};

use aws_config::BehaviorVersion;
use chrono::Utc;
use domain::{CheckExecutionMeta, CheckJobPayload, EventEnvelope, HttpMethod, MonitorHttpConfig};
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use tokio::time::MissedTickBehavior;
use tracing_subscriber::{EnvFilter, fmt};
use uuid::Uuid;

use crate::leader::{RENEW_INTERVAL_SECS, RedisLeaderElector};

const BATCH_SIZE: i64 = 100;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    init_tracing();

    let database_url = required_env("DATABASE_URL")?;
    let redis_url = required_env("REDIS_URL")?;
    let check_jobs_queue_url = required_env("SQS_CHECK_JOBS_URL")?;
    let aws_endpoint_url = std::env::var("AWS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let db = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await?;

    let redis_client = redis::Client::open(redis_url.as_str())?;
    let elector = RedisLeaderElector::new(redis_client);

    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let mut sqs_cfg = aws_sdk_sqs::config::Builder::from(&sdk_config);
    if let Some(endpoint) = aws_endpoint_url {
        sqs_cfg = sqs_cfg.endpoint_url(endpoint);
    }
    let sqs = aws_sdk_sqs::Client::from_conf(sqs_cfg.build());

    tracing::info!(
        instance_token = %elector.token(),
        queue_url = %check_jobs_queue_url,
        "alarmdown-scheduler started"
    );

    let mut is_leader = false;
    let mut dispatch_tick = tokio::time::interval(Duration::from_secs(1));
    dispatch_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut renew_tick = tokio::time::interval(Duration::from_secs(RENEW_INTERVAL_SECS));
    renew_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("scheduler shutting down");
                break;
            }
            _ = renew_tick.tick() => {
                if is_leader {
                    match elector.renew().await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!("lost scheduler leader lease");
                            is_leader = false;
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "failed to renew leader lease");
                            is_leader = false;
                        }
                    }
                }
            }
            _ = dispatch_tick.tick() => {
                if !is_leader {
                    match elector.try_acquire().await {
                        Ok(true) => {
                            is_leader = true;
                            tracing::info!(instance_token = %elector.token(), "acquired scheduler leader lease");
                        }
                        Ok(false) => continue,
                        Err(err) => {
                            tracing::warn!(error = %err, "leader acquire check failed");
                            continue;
                        }
                    }
                }

                if let Err(err) = dispatch_due_monitors(&db, &sqs, &check_jobs_queue_url).await {
                    tracing::error!(error = %err, "failed dispatching due monitors");
                }
            }
        }
    }

    if is_leader && let Err(err) = elector.release().await {
        tracing::warn!(error = %err, "failed releasing scheduler leader lease");
    }

    Ok(())
}

async fn dispatch_due_monitors(
    db: &PgPool,
    sqs: &aws_sdk_sqs::Client,
    queue_url: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut tx = db.begin().await?;

    let rows = sqlx::query(
        "WITH due AS (
            SELECT id
            FROM monitors
            WHERE current_status <> 'PAUSED' AND next_check_at <= NOW()
            ORDER BY next_check_at ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        UPDATE monitors m
        SET next_check_at = NOW() + make_interval(secs => m.interval_seconds)
        FROM due
        WHERE m.id = due.id
        RETURNING
            m.id, m.organization_id, m.url, m.method::text AS method,
            m.headers, m.body, m.follow_redirects, m.expected_status_codes,
            m.keyword, m.keyword_should_exist, m.verify_ssl,
            m.timeout_ms, m.degraded_threshold_ms, m.regions",
    )
    .bind(BATCH_SIZE)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    if rows.is_empty() {
        return Ok(());
    }

    let scheduled_at = Utc::now();
    for row in rows {
        let monitor_id: Uuid = row.try_get("id")?;
        let organization_id: Uuid = row.try_get("organization_id")?;
        let method_str: String = row.try_get("method")?;
        let method: HttpMethod = method_str.parse()?;
        let headers_val: serde_json::Value = row.try_get("headers")?;
        let headers: BTreeMap<String, String> =
            serde_json::from_value(headers_val).unwrap_or_default();
        let regions: Vec<String> = row.try_get("regions")?;

        let http_config = MonitorHttpConfig {
            url: row.try_get("url")?,
            method,
            headers,
            body: row.try_get("body")?,
            follow_redirects: row.try_get("follow_redirects")?,
            expected_status_codes: row.try_get("expected_status_codes")?,
            keyword: row.try_get("keyword")?,
            keyword_should_exist: row.try_get("keyword_should_exist")?,
            verify_ssl: row.try_get("verify_ssl")?,
            timeout_ms: row.try_get("timeout_ms")?,
            degraded_threshold_ms: row.try_get("degraded_threshold_ms")?,
        };

        for region in regions {
            let envelope = EventEnvelope::new(
                format!("sched-{monitor_id}-{region}-{}", scheduled_at.timestamp()),
                CheckJobPayload {
                    execution: CheckExecutionMeta {
                        monitor_id,
                        organization_id,
                        target_region: region.clone(),
                        scheduled_at,
                        is_confirmation: false,
                        attempt: 1,
                    },
                    http_config: http_config.clone(),
                },
            );

            let body = serde_json::to_string(&envelope)?;
            sqs.send_message()
                .queue_url(queue_url)
                .message_body(body)
                .send()
                .await?;
        }

        tracing::debug!(monitor_id = %monitor_id, "dispatched check jobs");
    }

    Ok(())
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
        .unwrap_or_else(|_| EnvFilter::new("info,scheduler=debug"));
    fmt().with_env_filter(filter).init();
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
