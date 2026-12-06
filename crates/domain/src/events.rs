use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::enums::{AlertType, CheckStatus, HttpMethod, MonitorStatus};

/// Versión actual del esquema de eventos SQS.
pub const CURRENT_SCHEMA_VERSION: u16 = 1;

/// Envoltorio común para todos los mensajes publicados en colas SQS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope<T> {
    pub schema_version: u16,
    pub event_id: Uuid,
    pub trace_id: String,
    pub emitted_at: DateTime<Utc>,
    pub payload: T,
}

impl<T> EventEnvelope<T> {
    /// Crea un envoltorio con `CURRENT_SCHEMA_VERSION`, nuevo `event_id` y timestamp UTC actual.
    pub fn new(trace_id: impl Into<String>, payload: T) -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            event_id: Uuid::new_v4(),
            trace_id: trace_id.into(),
            emitted_at: Utc::now(),
            payload,
        }
    }
}

/// Metadatos de ejecución y orquestación para la cola `check-jobs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckExecutionMeta {
    pub monitor_id: Uuid,
    pub organization_id: Uuid,
    pub target_region: String,
    pub scheduled_at: DateTime<Utc>,
    pub is_confirmation: bool,
    pub attempt: u32,
}

/// Configuración HTTP y criterios de validación enviados al `probe-worker` sin acceso a BD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorHttpConfig {
    pub url: String,
    pub method: HttpMethod,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub follow_redirects: bool,
    pub expected_status_codes: Vec<i32>,
    pub keyword: Option<String>,
    pub keyword_should_exist: bool,
    pub verify_ssl: bool,
    pub timeout_ms: i32,
    pub degraded_threshold_ms: i32,
}

/// Contrato de mensaje de la cola `check-jobs` (`scheduler` / `evaluator` -> `probe-worker`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckJobPayload {
    pub execution: CheckExecutionMeta,
    pub http_config: MonitorHttpConfig,
}

/// Contrato de mensaje de la cola `check-results` (`probe-worker` -> `evaluator`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResultPayload {
    pub monitor_id: Uuid,
    pub organization_id: Uuid,
    pub region: String,
    pub checked_at: DateTime<Utc>,
    pub status: CheckStatus,
    pub status_code: Option<i16>,
    pub response_time_ms: i32,
    pub error_message: Option<String>,
    pub is_confirmation: bool,
    pub attempt: u32,
}

/// Contrato de mensaje de la cola `alert-events` (`evaluator` -> `alert-dispatcher`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEventPayload {
    pub organization_id: Uuid,
    pub monitor_id: Uuid,
    pub monitor_name: String,
    pub incident_id: Option<Uuid>,
    pub alert_type: AlertType,
    pub previous_status: MonitorStatus,
    pub new_status: MonitorStatus,
    pub cause: String,
    pub occurred_at: DateTime<Utc>,
}
