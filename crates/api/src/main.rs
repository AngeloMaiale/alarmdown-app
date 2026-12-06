use std::{sync::Arc, time::Duration};

use api::{
    alerts::{AlertEventPublisher, LoggingAlertEventPublisher, SqsAlertEventPublisher},
    app::build_router,
    config::ApiConfig,
    security::{crypto::ChannelSecretCipher, jwt::JwtService},
    state::AppState,
};
use aws_config::BehaviorVersion;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    let config = ApiConfig::from_env()?;
    init_tracing(config.json_logs);

    let jwt = Arc::new(JwtService::from_ed_pem(
        &config.jwt_private_key_pem,
        &config.jwt_public_key_pem,
        config.access_token_ttl_secs,
    )?);
    let channel_cipher = Arc::new(ChannelSecretCipher::new(&config.channel_encryption_key));
    let alert_publisher = build_alert_publisher(&config).await;

    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await?;

    let redis = redis::Client::open(config.redis_url.as_str())?;
    let state = AppState::new(
        db,
        redis,
        jwt,
        config.refresh_token_ttl_secs,
        config.allow_private_monitor_targets,
        channel_cipher,
        alert_publisher,
    );
    let router = build_router(state);

    let addr = config.socket_addr();
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!(address = %addr, "alarmdown-api listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("alarmdown-api shut down gracefully");
    Ok(())
}

async fn build_alert_publisher(config: &ApiConfig) -> Arc<dyn AlertEventPublisher> {
    let Some(queue_url) = config.sqs_alert_events_url.clone() else {
        tracing::info!("SQS_ALERT_EVENTS_URL not set; using logging alert publisher");
        return Arc::new(LoggingAlertEventPublisher);
    };

    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let mut sqs_cfg = aws_sdk_sqs::config::Builder::from(&sdk_config);
    if let Some(endpoint) = &config.aws_endpoint_url {
        sqs_cfg = sqs_cfg.endpoint_url(endpoint);
    }
    let client = aws_sdk_sqs::Client::from_conf(sqs_cfg.build());
    tracing::info!(queue_url = %queue_url, "configured SQS alert publisher");
    Arc::new(SqsAlertEventPublisher::new(client, queue_url))
}

fn init_tracing(json_logs: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,api=debug,tower_http=info"));

    if json_logs {
        fmt().with_env_filter(filter).json().init();
    } else {
        fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
