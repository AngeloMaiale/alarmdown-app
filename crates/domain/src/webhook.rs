use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::enums::{AlertType, MonitorStatus};

/// Cabecera HTTP con el identificador único de entrega del webhook.
pub const HEADER_DELIVERY_ID: &str = "X-Alarmdown-Delivery-Id";

/// Cabecera HTTP con el timestamp UNIX (en segundos) de la firma.
pub const HEADER_TIMESTAMP: &str = "X-Alarmdown-Timestamp";

/// Cabecera HTTP con la firma HMAC-SHA256 (`sha256=<hex>`).
pub const HEADER_SIGNATURE: &str = "X-Alarmdown-Signature";

/// Carga útil JSON enviada hacia endpoints webhook de clientes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookPayload {
    pub delivery_id: Uuid,
    pub event: AlertType,
    pub organization_id: Uuid,
    pub monitor_id: Uuid,
    pub monitor_name: String,
    pub incident_id: Option<Uuid>,
    pub previous_status: MonitorStatus,
    pub new_status: MonitorStatus,
    pub cause: String,
    pub occurred_at: DateTime<Utc>,
}

/// Construye la cadena canónica a firmar con HMAC-SHA256: `"{delivery_id}.{timestamp}.{raw_body}"`.
pub fn build_webhook_signing_input(delivery_id: Uuid, timestamp: i64, raw_body: &str) -> String {
    format!("{delivery_id}.{timestamp}.{raw_body}")
}
