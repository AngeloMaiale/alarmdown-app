use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use domain::{
    AlertChannelType, AlertEventPayload, AlertType, ApiScope, EventEnvelope, MonitorStatus, Role,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::extractor::OrgAuth,
    error::ApiError,
    security::crypto::{REDACTED_SECRET, protect_channel_config, redact_channel_config},
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct CreateAlertChannelRequest {
    pub name: String,
    pub channel_type: AlertChannelType,
    pub config: Value,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAlertChannelRequest {
    pub name: Option<String>,
    pub config: Option<Value>,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct AlertChannelResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub channel_type: AlertChannelType,
    pub config: Value,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct TestAlertChannelResponse {
    pub status: &'static str,
    pub event_id: Uuid,
    pub channel_id: Uuid,
}

/// `POST /api/v1/alert-channels` — crea un canal de alerta cifrando sus secretos con AES-256-GCM.
pub async fn create_alert_channel(
    State(state): State<AppState>,
    auth: OrgAuth,
    Json(req): Json<CreateAlertChannelRequest>,
) -> Result<(StatusCode, Json<AlertChannelResponse>), ApiError> {
    auth.authorize(Role::Worker, ApiScope::AlertsWrite)?;

    let name = validate_channel_name(&req.name)?;
    let protected_config = protect_channel_config(
        req.channel_type,
        &req.config,
        &state.channel_cipher,
        state.allow_private_monitor_targets,
    )?;

    let row = sqlx::query(
        "INSERT INTO alert_channels (organization_id, name, channel_type, config, is_enabled)
         VALUES ($1, $2, $3::text::alert_channel_type, $4, $5)
         RETURNING
            id, organization_id, name, channel_type::text AS channel_type,
            config, is_enabled, created_at, updated_at",
    )
    .bind(auth.organization_id)
    .bind(&name)
    .bind(req.channel_type.as_str())
    .bind(&protected_config)
    .bind(req.is_enabled.unwrap_or(true))
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(map_channel_row(&row)?)))
}

/// `GET /api/v1/alert-channels` — lista los canales de la organización con secretos enmascarados.
pub async fn list_alert_channels(
    State(state): State<AppState>,
    auth: OrgAuth,
) -> Result<Json<Vec<AlertChannelResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::AlertsRead)?;

    let rows = sqlx::query(
        "SELECT
            id, organization_id, name, channel_type::text AS channel_type,
            config, is_enabled, created_at, updated_at
         FROM alert_channels
         WHERE organization_id = $1
         ORDER BY created_at DESC",
    )
    .bind(auth.organization_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(map_channel_row(&row)?);
    }

    Ok(Json(items))
}

/// `PATCH /api/v1/alert-channels/{id}` — actualiza un canal preservando secretos cifrados si se omiten.
pub async fn update_alert_channel(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(channel_id): Path<Uuid>,
    Json(req): Json<UpdateAlertChannelRequest>,
) -> Result<Json<AlertChannelResponse>, ApiError> {
    auth.authorize(Role::Worker, ApiScope::AlertsWrite)?;

    let mut tx = state.db.begin().await?;

    let existing = sqlx::query(
        "SELECT name, channel_type::text AS channel_type, config, is_enabled
         FROM alert_channels
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(channel_id)
    .bind(auth.organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(existing) = existing else {
        return Err(ApiError::NotFound("alert channel not found".to_string()));
    };

    let channel_type: AlertChannelType = existing
        .try_get::<String, _>("channel_type")?
        .parse()
        .map_err(|msg: String| ApiError::Internal(msg.into()))?;

    let existing_name: String = existing.try_get("name")?;
    let next_name = match req.name {
        Some(raw) => validate_channel_name(&raw)?,
        None => existing_name,
    };

    let existing_config: Value = existing.try_get("config")?;
    let next_config = match req.config {
        Some(incoming) => {
            let merged = preserve_redacted_secret(channel_type, &existing_config, incoming)?;
            protect_channel_config(
                channel_type,
                &merged,
                &state.channel_cipher,
                state.allow_private_monitor_targets,
            )?
        }
        None => existing_config,
    };

    let next_enabled = req.is_enabled.unwrap_or(existing.try_get("is_enabled")?);

    let updated = sqlx::query(
        "UPDATE alert_channels
         SET name = $3, config = $4, is_enabled = $5
         WHERE id = $1 AND organization_id = $2
         RETURNING
            id, organization_id, name, channel_type::text AS channel_type,
            config, is_enabled, created_at, updated_at",
    )
    .bind(channel_id)
    .bind(auth.organization_id)
    .bind(&next_name)
    .bind(&next_config)
    .bind(next_enabled)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(map_channel_row(&updated)?))
}

/// `DELETE /api/v1/alert-channels/{id}` — elimina un canal de alerta de la organización.
pub async fn delete_alert_channel(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(channel_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.authorize(Role::Worker, ApiScope::AlertsWrite)?;

    let row = sqlx::query(
        "DELETE FROM alert_channels
         WHERE id = $1 AND organization_id = $2
         RETURNING id",
    )
    .bind(channel_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    if row.is_none() {
        return Err(ApiError::NotFound("alert channel not found".to_string()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/alert-channels/{id}/test` — valida y publica un evento de prueba hacia `alert-events`.
pub async fn test_alert_channel(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(channel_id): Path<Uuid>,
) -> Result<(StatusCode, Json<TestAlertChannelResponse>), ApiError> {
    auth.authorize(Role::Worker, ApiScope::AlertsWrite)?;

    let row = sqlx::query(
        "SELECT name, is_enabled
         FROM alert_channels
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(channel_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::NotFound("alert channel not found".to_string()));
    };

    let is_enabled: bool = row.try_get("is_enabled")?;
    if !is_enabled {
        return Err(ApiError::Conflict(
            "cannot test a disabled alert channel".to_string(),
        ));
    }

    let name: String = row.try_get("name")?;
    let envelope = EventEnvelope::new(
        format!("test-channel-{channel_id}"),
        AlertEventPayload {
            organization_id: auth.organization_id,
            monitor_id: Uuid::nil(),
            monitor_name: format!("Test Alert ({name})"),
            incident_id: None,
            alert_type: AlertType::Down,
            previous_status: MonitorStatus::Up,
            new_status: MonitorStatus::Down,
            cause: format!("Manual test triggered for alert channel '{name}'"),
            occurred_at: Utc::now(),
        },
    );

    let event_id = envelope.event_id;
    state.alert_publisher.publish_alert_event(envelope).await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(TestAlertChannelResponse {
            status: "queued",
            event_id,
            channel_id,
        }),
    ))
}

fn validate_channel_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err(ApiError::Validation(
            "alert channel name must be between 1 and 120 characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn preserve_redacted_secret(
    channel_type: AlertChannelType,
    existing: &Value,
    incoming: Value,
) -> Result<Value, ApiError> {
    let mut incoming_obj = incoming
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::Validation("channel config must be a JSON object".to_string()))?;

    let secret_key = match channel_type {
        AlertChannelType::Telegram => Some("bot_token"),
        AlertChannelType::Webhook => Some("signing_secret"),
        AlertChannelType::Email => None,
    };

    if let Some(key) = secret_key {
        let should_preserve = match incoming_obj.get(key) {
            None => true,
            Some(Value::String(s)) if s.trim() == REDACTED_SECRET => true,
            _ => false,
        };
        if should_preserve && let Some(prev_val) = existing.get(key) {
            incoming_obj.insert(key.to_string(), prev_val.clone());
        }
    }

    Ok(Value::Object(incoming_obj))
}

fn map_channel_row(row: &sqlx::postgres::PgRow) -> Result<AlertChannelResponse, ApiError> {
    let channel_type: AlertChannelType = row
        .try_get::<String, _>("channel_type")?
        .parse()
        .map_err(|msg: String| ApiError::Internal(msg.into()))?;
    let raw_config: Value = row.try_get("config")?;

    Ok(AlertChannelResponse {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        channel_type,
        config: redact_channel_config(channel_type, &raw_config),
        is_enabled: row.try_get("is_enabled")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}
