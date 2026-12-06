use std::{future::Future, pin::Pin};

use domain::{AlertEventPayload, EventEnvelope};

use crate::error::ApiError;

/// Puerto para publicar eventos de alerta hacia el pipeline asíncrono (SQS `alert-events`).
pub trait AlertEventPublisher: Send + Sync {
    fn publish_alert_event(
        &self,
        envelope: EventEnvelope<AlertEventPayload>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send + '_>>;
}

/// Implementación de respaldo cuando `SQS_ALERT_EVENTS_URL` no está configurada.
pub struct LoggingAlertEventPublisher;

impl AlertEventPublisher for LoggingAlertEventPublisher {
    fn publish_alert_event(
        &self,
        envelope: EventEnvelope<AlertEventPayload>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send + '_>> {
        Box::pin(async move {
            tracing::info!(
                event_id = %envelope.event_id,
                trace_id = %envelope.trace_id,
                organization_id = %envelope.payload.organization_id,
                monitor_id = %envelope.payload.monitor_id,
                alert_type = ?envelope.payload.alert_type,
                "queued alert event (logging publisher)"
            );
            Ok(())
        })
    }
}

/// Publicador real hacia Amazon SQS (`alert-events`).
pub struct SqsAlertEventPublisher {
    client: aws_sdk_sqs::Client,
    queue_url: String,
}

impl SqsAlertEventPublisher {
    /// Crea una instancia apuntando a la cola `alert-events`.
    pub fn new(client: aws_sdk_sqs::Client, queue_url: String) -> Self {
        Self { client, queue_url }
    }
}

impl AlertEventPublisher for SqsAlertEventPublisher {
    fn publish_alert_event(
        &self,
        envelope: EventEnvelope<AlertEventPayload>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send + '_>> {
        Box::pin(async move {
            let body = serde_json::to_string(&envelope).map_err(ApiError::internal)?;
            self.client
                .send_message()
                .queue_url(&self.queue_url)
                .message_body(body)
                .send()
                .await
                .map_err(ApiError::internal)?;

            tracing::info!(
                event_id = %envelope.event_id,
                trace_id = %envelope.trace_id,
                queue_url = %self.queue_url,
                "published alert event to SQS"
            );
            Ok(())
        })
    }
}
