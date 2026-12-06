use aws_sdk_sesv2::types::{Body, Content, Destination, EmailContent, Message};
use chrono::Utc;
use domain::{
    AlertEventPayload, HEADER_DELIVERY_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP, WebhookPayload,
};
use serde::Serialize;
use uuid::Uuid;

use crate::crypto::sign_webhook_payload;

#[derive(Serialize)]
struct TelegramMessage<'a> {
    chat_id: &'a str,
    text: String,
}

/// Envía una notificación al canal de Telegram configurado.
pub async fn deliver_telegram(
    http: &reqwest::Client,
    api_base_url: &str,
    bot_token: &str,
    chat_id: &str,
    alert: &AlertEventPayload,
) -> Result<(), String> {
    let base = api_base_url.trim_end_matches('/');
    let url = format!("{base}/bot{bot_token}/sendMessage");
    let text = format!(
        "[Alarmdown] {:?} — {}\nEstado: {:?} -> {:?}\nCausa: {}\nFecha: {}",
        alert.alert_type,
        alert.monitor_name,
        alert.previous_status,
        alert.new_status,
        alert.cause,
        alert.occurred_at.to_rfc3339(),
    );

    let resp = http
        .post(&url)
        .json(&TelegramMessage { chat_id, text })
        .send()
        .await
        .map_err(|err| format!("telegram request failed: {err}"))?;

    if !resp.status().is_success() {
        return Err(format!("telegram API returned HTTP {}", resp.status()));
    }
    Ok(())
}

/// Envía una notificación de correo mediante AWS SESv2.
pub async fn deliver_email_ses(
    ses: &aws_sdk_sesv2::Client,
    from_email: &str,
    to_email: &str,
    alert: &AlertEventPayload,
) -> Result<(), String> {
    let subject = format!("[Alarmdown] {:?}: {}", alert.alert_type, alert.monitor_name);
    let body_text = format!(
        "Monitor: {}\nTransición: {:?} -> {:?}\nCausa: {}\nOcurrido: {}\n",
        alert.monitor_name,
        alert.previous_status,
        alert.new_status,
        alert.cause,
        alert.occurred_at.to_rfc3339(),
    );

    let destination = Destination::builder().to_addresses(to_email).build();

    let message = Message::builder()
        .subject(
            Content::builder()
                .data(subject)
                .charset("UTF-8")
                .build()
                .map_err(|e| e.to_string())?,
        )
        .body(
            Body::builder()
                .text(
                    Content::builder()
                        .data(body_text)
                        .charset("UTF-8")
                        .build()
                        .map_err(|e| e.to_string())?,
                )
                .build(),
        )
        .build();

    let content = EmailContent::builder().simple(message).build();

    ses.send_email()
        .from_email_address(from_email)
        .destination(destination)
        .content(content)
        .send()
        .await
        .map_err(|err| format!("SES send_email failed: {err}"))?;

    Ok(())
}

/// Envía un webhook firmado con HMAC-SHA256, timestamp y `delivery_id` único.
pub async fn deliver_webhook(
    http: &reqwest::Client,
    url: &str,
    signing_secret: &str,
    alert: &AlertEventPayload,
) -> Result<(), String> {
    let delivery_id = Uuid::new_v4();
    let timestamp = Utc::now().timestamp();

    let payload = WebhookPayload {
        delivery_id,
        event: alert.alert_type,
        organization_id: alert.organization_id,
        monitor_id: alert.monitor_id,
        monitor_name: alert.monitor_name.clone(),
        incident_id: alert.incident_id,
        previous_status: alert.previous_status,
        new_status: alert.new_status,
        cause: alert.cause.clone(),
        occurred_at: alert.occurred_at,
    };

    let raw_body =
        serde_json::to_string(&payload).map_err(|err| format!("webhook serialize error: {err}"))?;
    let signature = sign_webhook_payload(signing_secret, delivery_id, timestamp, &raw_body)?;

    let resp = http
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_DELIVERY_ID, delivery_id.to_string())
        .header(HEADER_TIMESTAMP, timestamp.to_string())
        .header(HEADER_SIGNATURE, signature)
        .body(raw_body)
        .send()
        .await
        .map_err(|err| format!("webhook HTTP request failed: {err}"))?;

    if !resp.status().is_success() {
        return Err(format!("webhook endpoint returned HTTP {}", resp.status()));
    }
    Ok(())
}
