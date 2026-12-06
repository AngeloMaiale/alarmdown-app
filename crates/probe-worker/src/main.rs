mod probe;

use aws_config::BehaviorVersion;
use domain::{CheckJobPayload, EventEnvelope};
use tokio::task::JoinSet;
use tracing_subscriber::{EnvFilter, fmt};

use crate::probe::execute_probe;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    init_tracing();

    let check_jobs_url = required_env("SQS_CHECK_JOBS_URL")?;
    let check_results_url = required_env("SQS_CHECK_RESULTS_URL")?;
    let worker_region_override = std::env::var("WORKER_REGION")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let allow_private = std::env::var("ALLOW_PRIVATE_MONITOR_TARGETS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    let aws_endpoint_url = std::env::var("AWS_ENDPOINT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let mut sqs_cfg = aws_sdk_sqs::config::Builder::from(&sdk_config);
    if let Some(endpoint) = aws_endpoint_url {
        sqs_cfg = sqs_cfg.endpoint_url(endpoint);
    }
    let sqs = aws_sdk_sqs::Client::from_conf(sqs_cfg.build());

    tracing::info!(
        check_jobs_url = %check_jobs_url,
        check_results_url = %check_results_url,
        allow_private = allow_private,
        "alarmdown-probe-worker started"
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let receive_fut = sqs
            .receive_message()
            .queue_url(&check_jobs_url)
            .max_number_of_messages(10)
            .wait_time_seconds(20)
            .send();

        let output = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("probe-worker shutting down");
                break;
            }
            res = receive_fut => {
                match res {
                    Ok(out) => out,
                    Err(err) => {
                        tracing::error!(error = %err, "SQS receive_message failed on check-jobs");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        continue;
                    }
                }
            }
        };

        let messages = output.messages.unwrap_or_default();
        if messages.is_empty() {
            continue;
        }

        let mut tasks = JoinSet::new();
        for msg in messages {
            let sqs = sqs.clone();
            let jobs_url = check_jobs_url.clone();
            let results_url = check_results_url.clone();
            let region_override = worker_region_override.clone();

            tasks.spawn(async move {
                let Some(body) = msg.body else {
                    return;
                };
                let receipt = msg.receipt_handle;

                let envelope: EventEnvelope<CheckJobPayload> = match serde_json::from_str(&body) {
                    Ok(env) => env,
                    Err(err) => {
                        tracing::error!(error = %err, "malformed CheckJobPayload message");
                        return;
                    }
                };

                let region = region_override
                    .as_deref()
                    .unwrap_or(&envelope.payload.execution.target_region);

                let result_payload = execute_probe(&envelope.payload, region, allow_private).await;
                let result_envelope = EventEnvelope::new(envelope.trace_id, result_payload);

                let serialized = match serde_json::to_string(&result_envelope) {
                    Ok(s) => s,
                    Err(err) => {
                        tracing::error!(error = %err, "failed serializing CheckResultPayload");
                        return;
                    }
                };

                if let Err(err) = sqs
                    .send_message()
                    .queue_url(&results_url)
                    .message_body(serialized)
                    .send()
                    .await
                {
                    tracing::error!(error = %err, "failed publishing to check-results");
                    return;
                }

                if let Some(handle) = receipt
                    && let Err(err) = sqs
                        .delete_message()
                        .queue_url(&jobs_url)
                        .receipt_handle(handle)
                        .send()
                        .await
                {
                    tracing::warn!(error = %err, "failed deleting message from check-jobs");
                }
            });
        }

        while tasks.join_next().await.is_some() {}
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
        .unwrap_or_else(|_| EnvFilter::new("info,probe_worker=debug"));
    fmt().with_env_filter(filter).init();
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
