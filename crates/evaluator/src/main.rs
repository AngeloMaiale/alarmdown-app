mod maintenance;

use std::{collections::BTreeMap, time::Duration};

use aws_config::BehaviorVersion;
use chrono::{DateTime, Utc};
use domain::{
    AlertEventPayload, CheckExecutionMeta, CheckJobPayload, CheckResultPayload, CheckStatus,
    EventEnvelope, HttpMethod, MonitorHttpConfig, MonitorSnapshot, MonitorStatus, TransitionInput,
    evaluate_transition,
};
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use tracing_subscriber::{EnvFilter, fmt};
use uuid::Uuid;

use crate::maintenance::{MaintenanceRule, is_window_active};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    init_tracing();

    let database_url = required_env("DATABASE_URL")?;
    let redis_url = required_env("REDIS_URL")?;
    let check_results_url = required_env("SQS_CHECK_RESULTS_URL")?;
    let check_jobs_url = required_env("SQS_CHECK_JOBS_URL")?;
    let alert_events_url = required_env("SQS_ALERT_EVENTS_URL")?;
    let aws_endpoint_url = std::env::var("AWS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await?;

    let redis_client = redis::Client::open(redis_url.as_str())?;

    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let mut sqs_cfg = aws_sdk_sqs::config::Builder::from(&sdk_config);
    if let Some(endpoint) = aws_endpoint_url {
        sqs_cfg = sqs_cfg.endpoint_url(endpoint);
    }
    let sqs = aws_sdk_sqs::Client::from_conf(sqs_cfg.build());

    tracing::info!(
        check_results_url = %check_results_url,
        "alarmdown-evaluator started"
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let receive_fut = sqs
            .receive_message()
            .queue_url(&check_results_url)
            .max_number_of_messages(10)
            .wait_time_seconds(20)
            .send();

        let output = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("evaluator shutting down");
                break;
            }
            res = receive_fut => {
                match res {
                    Ok(out) => out,
                    Err(err) => {
                        tracing::error!(error = %err, "SQS receive_message failed on check-results");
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

            let envelope: EventEnvelope<CheckResultPayload> = match serde_json::from_str(&body) {
                Ok(env) => env,
                Err(err) => {
                    tracing::error!(error = %err, "malformed CheckResultPayload message");
                    continue;
                }
            };

            if let Err(err) = process_result(
                &db,
                &redis_client,
                &sqs,
                &check_jobs_url,
                &alert_events_url,
                envelope,
            )
            .await
            {
                tracing::error!(error = %err, "failed evaluating check result");
                continue;
            }

            if let Some(handle) = receipt
                && let Err(err) = sqs
                    .delete_message()
                    .queue_url(&check_results_url)
                    .receipt_handle(handle)
                    .send()
                    .await
            {
                tracing::warn!(error = %err, "failed deleting message from check-results");
            }
        }
    }

    Ok(())
}

async fn process_result(
    db: &PgPool,
    redis_client: &redis::Client,
    sqs: &aws_sdk_sqs::Client,
    check_jobs_url: &str,
    alert_events_url: &str,
    envelope: EventEnvelope<CheckResultPayload>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let payload = envelope.payload;

    sqlx::query(
        "INSERT INTO check_results (monitor_id, region, checked_at, status, status_code, response_time_ms, error_message)
         VALUES ($1, $2, $3, $4::text::check_status, $5, $6, $7)",
    )
    .bind(payload.monitor_id)
    .bind(&payload.region)
    .bind(payload.checked_at)
    .bind(payload.status.as_str())
    .bind(payload.status_code)
    .bind(payload.response_time_ms)
    .bind(&payload.error_message)
    .execute(db)
    .await?;

    let in_maintenance =
        check_org_maintenance(db, payload.organization_id, payload.checked_at).await?;

    let mut tx = db.begin().await?;

    let monitor_row = sqlx::query(
        "SELECT
            name, url, method::text AS method, headers, body, follow_redirects,
            expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            current_status::text AS current_status,
            consecutive_successes, consecutive_failures
         FROM monitors
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(payload.monitor_id)
    .bind(payload.organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = monitor_row else {
        tx.rollback().await?;
        tracing::warn!(monitor_id = %payload.monitor_id, "monitor missing during evaluation");
        return Ok(());
    };

    let interval_seconds: i32 = row.try_get("interval_seconds")?;
    let failed_region_count = update_failed_regions(
        redis_client,
        payload.monitor_id,
        &payload.region,
        payload.status == CheckStatus::Down,
        interval_seconds,
    )
    .await?;

    let prev_status: MonitorStatus = row.try_get::<String, _>("current_status")?.parse()?;
    let snapshot = MonitorSnapshot {
        current_status: prev_status,
        consecutive_successes: row.try_get("consecutive_successes")?,
        consecutive_failures: row.try_get("consecutive_failures")?,
        confirmation_retries: row.try_get("confirmation_retries")?,
        recovery_threshold: row.try_get("recovery_threshold")?,
        failure_region_threshold: row.try_get("failure_region_threshold")?,
    };

    let decision = evaluate_transition(
        snapshot,
        TransitionInput {
            check_status: payload.status,
            is_confirmation: payload.is_confirmation,
            attempt: payload.attempt,
            failed_region_count,
            in_maintenance,
        },
    );

    sqlx::query(
        "UPDATE monitors
         SET
            current_status = $2::text::monitor_status,
            consecutive_successes = $3,
            consecutive_failures = $4,
            last_checked_at = $5,
            last_status_change_at = CASE
                WHEN $6 THEN NOW()
                ELSE last_status_change_at
            END
         WHERE id = $1",
    )
    .bind(payload.monitor_id)
    .bind(decision.new_status.as_str())
    .bind(decision.consecutive_successes)
    .bind(decision.consecutive_failures)
    .bind(payload.checked_at)
    .bind(decision.status_changed)
    .execute(&mut *tx)
    .await?;

    let cause = build_cause(&payload);
    let mut incident_id: Option<Uuid> = None;

    if decision.open_incident {
        let inserted_id: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO incidents (monitor_id, started_at, cause)
             VALUES ($1, $2, $3)
             ON CONFLICT (monitor_id) WHERE resolved_at IS NULL DO NOTHING
             RETURNING id",
        )
        .bind(payload.monitor_id)
        .bind(payload.checked_at)
        .bind(&cause)
        .fetch_optional(&mut *tx)
        .await?;

        incident_id = match inserted_id {
            Some(id) => Some(id),
            None => {
                sqlx::query_scalar(
                    "SELECT id FROM incidents WHERE monitor_id = $1 AND resolved_at IS NULL",
                )
                .bind(payload.monitor_id)
                .fetch_optional(&mut *tx)
                .await?
            }
        };
    } else if decision.resolve_incident {
        incident_id = sqlx::query_scalar(
            "UPDATE incidents
             SET resolved_at = $2
             WHERE monitor_id = $1 AND resolved_at IS NULL
             RETURNING id",
        )
        .bind(payload.monitor_id)
        .bind(payload.checked_at)
        .fetch_optional(&mut *tx)
        .await?;
    }

    let monitor_name: String = row.try_get("name")?;
    let confirmation_http_config = if decision.enqueue_confirmation.is_some() {
        let method: HttpMethod = row.try_get::<String, _>("method")?.parse()?;
        let headers_val: serde_json::Value = row.try_get("headers")?;
        let headers: BTreeMap<String, String> =
            serde_json::from_value(headers_val).unwrap_or_default();
        Some(MonitorHttpConfig {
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
        })
    } else {
        None
    };

    tx.commit().await?;

    if let (Some(next_attempt), Some(http_config)) =
        (decision.enqueue_confirmation, confirmation_http_config)
    {
        let job_env = EventEnvelope::new(
            envelope.trace_id.clone(),
            CheckJobPayload {
                execution: CheckExecutionMeta {
                    monitor_id: payload.monitor_id,
                    organization_id: payload.organization_id,
                    target_region: payload.region.clone(),
                    scheduled_at: Utc::now(),
                    is_confirmation: true,
                    attempt: next_attempt,
                },
                http_config,
            },
        );
        let body = serde_json::to_string(&job_env)?;
        sqs.send_message()
            .queue_url(check_jobs_url)
            .delay_seconds(5)
            .message_body(body)
            .send()
            .await?;

        tracing::info!(
            monitor_id = %payload.monitor_id,
            attempt = next_attempt,
            "enqueued confirmation check with 5s delay"
        );
    }

    if let Some(alert_type) = decision.emit_alert {
        let alert_env = EventEnvelope::new(
            envelope.trace_id,
            AlertEventPayload {
                organization_id: payload.organization_id,
                monitor_id: payload.monitor_id,
                monitor_name,
                incident_id,
                alert_type,
                previous_status: prev_status,
                new_status: decision.new_status,
                cause,
                occurred_at: payload.checked_at,
            },
        );
        let body = serde_json::to_string(&alert_env)?;
        sqs.send_message()
            .queue_url(alert_events_url)
            .message_body(body)
            .send()
            .await?;

        tracing::info!(
            monitor_id = %payload.monitor_id,
            alert_type = ?alert_type,
            new_status = ?decision.new_status,
            "published alert event to SQS"
        );
    }

    Ok(())
}

async fn check_org_maintenance(
    db: &PgPool,
    organization_id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT timezone, is_recurring, cron_expression, duration_minutes, starts_at, ends_at
         FROM maintenance_windows
         WHERE organization_id = $1 AND is_active = TRUE",
    )
    .bind(organization_id)
    .fetch_all(db)
    .await?;

    for row in rows {
        let rule = MaintenanceRule {
            timezone: row.try_get("timezone")?,
            is_recurring: row.try_get("is_recurring")?,
            cron_expression: row.try_get("cron_expression")?,
            duration_minutes: row.try_get("duration_minutes")?,
            starts_at: row.try_get("starts_at")?,
            ends_at: row.try_get("ends_at")?,
        };
        if is_window_active(&rule, now) {
            return Ok(true);
        }
    }

    Ok(false)
}

async fn update_failed_regions(
    redis_client: &redis::Client,
    monitor_id: Uuid,
    region: &str,
    is_failure: bool,
    interval_seconds: i32,
) -> Result<i32, redis::RedisError> {
    let key = format!("failed_regions:{monitor_id}");
    let mut conn = redis_client.get_multiplexed_async_connection().await?;

    if is_failure {
        let ttl = (interval_seconds.max(60) * 2) as i64;
        let _: i64 = redis::cmd("SADD")
            .arg(&key)
            .arg(region)
            .query_async(&mut conn)
            .await?;
        let _: i64 = redis::cmd("EXPIRE")
            .arg(&key)
            .arg(ttl)
            .query_async(&mut conn)
            .await?;
        let count: i32 = redis::cmd("SCARD").arg(&key).query_async(&mut conn).await?;
        Ok(count)
    } else {
        let _: i64 = redis::cmd("DEL").arg(&key).query_async(&mut conn).await?;
        Ok(0)
    }
}

fn build_cause(payload: &CheckResultPayload) -> String {
    if let Some(msg) = &payload.error_message {
        return msg.clone();
    }
    if let Some(code) = payload.status_code {
        return match payload.status {
            CheckStatus::Up => format!("HTTP {code} ({} ms)", payload.response_time_ms),
            CheckStatus::Degraded => {
                format!(
                    "HTTP {code} degraded latency ({} ms)",
                    payload.response_time_ms
                )
            }
            CheckStatus::Down => format!("HTTP {code}"),
        };
    }
    format!(
        "Status {:?} ({} ms)",
        payload.status, payload.response_time_ms
    )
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
        .unwrap_or_else(|_| EnvFilter::new("info,evaluator=debug"));
    fmt().with_env_filter(filter).init();
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
