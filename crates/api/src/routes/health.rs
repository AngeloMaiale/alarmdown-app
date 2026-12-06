use axum::{Json, extract::State};
use http::StatusCode;
use serde::Serialize;

use crate::state::AppState;

/// Respuesta de liveness probe (`GET /healthz`).
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
}

/// Detalle por dependencia en el readiness probe.
#[derive(Debug, Serialize)]
pub struct ReadinessChecks {
    pub postgres: &'static str,
    pub redis: &'static str,
}

/// Respuesta de readiness probe (`GET /readyz`).
#[derive(Debug, Serialize)]
pub struct ReadinessResponse {
    pub status: &'static str,
    pub checks: ReadinessChecks,
}

/// Sonda rápida de proceso vivo (sin dependencias externas).
pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "alarmdown-api",
    })
}

/// Sonda de disponibilidad verificando PostgreSQL y Redis en paralelo.
pub async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<ReadinessResponse>) {
    let (pg_ok, redis_ok) = tokio::join!(state.check_postgres(), state.check_redis());
    let all_ok = pg_ok && redis_ok;

    let status_code = if all_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let body = ReadinessResponse {
        status: if all_ok { "ok" } else { "degraded" },
        checks: ReadinessChecks {
            postgres: if pg_ok { "ok" } else { "error" },
            redis: if redis_ok { "ok" } else { "error" },
        },
    };

    (status_code, Json(body))
}
