use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use domain::{ApiScope, Role};
use http::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::extractor::OrgAuth, error::ApiError, state::AppState};

#[derive(Debug, Deserialize)]
pub struct CreateMaintenanceWindowRequest {
    pub name: String,
    pub timezone: Option<String>,
    pub is_recurring: bool,
    pub cron_expression: Option<String>,
    pub duration_minutes: Option<i32>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMaintenanceWindowRequest {
    pub name: Option<String>,
    pub timezone: Option<String>,
    pub is_recurring: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub cron_expression: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub duration_minutes: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub starts_at: Option<Option<DateTime<Utc>>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub ends_at: Option<Option<DateTime<Utc>>>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct MaintenanceWindowResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub timezone: String,
    pub is_recurring: bool,
    pub cron_expression: Option<String>,
    pub duration_minutes: Option<i32>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

struct ValidatedMaintenance {
    name: String,
    timezone: String,
    is_recurring: bool,
    cron_expression: Option<String>,
    duration_minutes: Option<i32>,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    is_active: bool,
}

/// `POST /api/v1/maintenance-windows` — crea una ventana de mantenimiento puntual o recurrente.
pub async fn create_maintenance_window(
    State(state): State<AppState>,
    auth: OrgAuth,
    Json(req): Json<CreateMaintenanceWindowRequest>,
) -> Result<(StatusCode, Json<MaintenanceWindowResponse>), ApiError> {
    auth.authorize(Role::Worker, ApiScope::MaintenanceWrite)?;

    let validated = validate_maintenance(MaintenanceInput {
        name: req.name,
        timezone: req.timezone.unwrap_or_else(|| "UTC".to_string()),
        is_recurring: req.is_recurring,
        cron_expression: req.cron_expression,
        duration_minutes: req.duration_minutes,
        starts_at: req.starts_at,
        ends_at: req.ends_at,
        is_active: req.is_active.unwrap_or(true),
    })?;

    let row = sqlx::query(
        "INSERT INTO maintenance_windows (
            organization_id, name, timezone, is_recurring,
            cron_expression, duration_minutes, starts_at, ends_at, is_active
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING
            id, organization_id, name, timezone, is_recurring,
            cron_expression, duration_minutes, starts_at, ends_at,
            is_active, created_at, updated_at",
    )
    .bind(auth.organization_id)
    .bind(&validated.name)
    .bind(&validated.timezone)
    .bind(validated.is_recurring)
    .bind(&validated.cron_expression)
    .bind(validated.duration_minutes)
    .bind(validated.starts_at)
    .bind(validated.ends_at)
    .bind(validated.is_active)
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(map_maintenance_row(&row)?)))
}

/// `GET /api/v1/maintenance-windows` — lista las ventanas de mantenimiento de la organización.
pub async fn list_maintenance_windows(
    State(state): State<AppState>,
    auth: OrgAuth,
) -> Result<Json<Vec<MaintenanceWindowResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::MaintenanceRead)?;

    let rows = sqlx::query(
        "SELECT
            id, organization_id, name, timezone, is_recurring,
            cron_expression, duration_minutes, starts_at, ends_at,
            is_active, created_at, updated_at
         FROM maintenance_windows
         WHERE organization_id = $1
         ORDER BY created_at DESC",
    )
    .bind(auth.organization_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(map_maintenance_row(&row)?);
    }
    Ok(Json(items))
}

/// `PATCH /api/v1/maintenance-windows/{id}` — actualiza una ventana de mantenimiento.
pub async fn update_maintenance_window(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(window_id): Path<Uuid>,
    Json(req): Json<UpdateMaintenanceWindowRequest>,
) -> Result<Json<MaintenanceWindowResponse>, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MaintenanceWrite)?;

    let mut tx = state.db.begin().await?;

    let existing = sqlx::query(
        "SELECT
            name, timezone, is_recurring, cron_expression, duration_minutes,
            starts_at, ends_at, is_active
         FROM maintenance_windows
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(window_id)
    .bind(auth.organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(existing) = existing else {
        return Err(ApiError::NotFound(
            "maintenance window not found".to_string(),
        ));
    };

    let validated = validate_maintenance(MaintenanceInput {
        name: req.name.unwrap_or(existing.try_get("name")?),
        timezone: req.timezone.unwrap_or(existing.try_get("timezone")?),
        is_recurring: req
            .is_recurring
            .unwrap_or(existing.try_get("is_recurring")?),
        cron_expression: req
            .cron_expression
            .unwrap_or(existing.try_get("cron_expression")?),
        duration_minutes: req
            .duration_minutes
            .unwrap_or(existing.try_get("duration_minutes")?),
        starts_at: req.starts_at.unwrap_or(existing.try_get("starts_at")?),
        ends_at: req.ends_at.unwrap_or(existing.try_get("ends_at")?),
        is_active: req.is_active.unwrap_or(existing.try_get("is_active")?),
    })?;

    let updated = sqlx::query(
        "UPDATE maintenance_windows
         SET
            name = $3,
            timezone = $4,
            is_recurring = $5,
            cron_expression = $6,
            duration_minutes = $7,
            starts_at = $8,
            ends_at = $9,
            is_active = $10
         WHERE id = $1 AND organization_id = $2
         RETURNING
            id, organization_id, name, timezone, is_recurring,
            cron_expression, duration_minutes, starts_at, ends_at,
            is_active, created_at, updated_at",
    )
    .bind(window_id)
    .bind(auth.organization_id)
    .bind(&validated.name)
    .bind(&validated.timezone)
    .bind(validated.is_recurring)
    .bind(&validated.cron_expression)
    .bind(validated.duration_minutes)
    .bind(validated.starts_at)
    .bind(validated.ends_at)
    .bind(validated.is_active)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(map_maintenance_row(&updated)?))
}

/// `DELETE /api/v1/maintenance-windows/{id}` — elimina una ventana de mantenimiento.
pub async fn delete_maintenance_window(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(window_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MaintenanceWrite)?;

    let row = sqlx::query(
        "DELETE FROM maintenance_windows
         WHERE id = $1 AND organization_id = $2
         RETURNING id",
    )
    .bind(window_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    if row.is_none() {
        return Err(ApiError::NotFound(
            "maintenance window not found".to_string(),
        ));
    }

    Ok(StatusCode::NO_CONTENT)
}

struct MaintenanceInput {
    name: String,
    timezone: String,
    is_recurring: bool,
    cron_expression: Option<String>,
    duration_minutes: Option<i32>,
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    is_active: bool,
}

fn validate_maintenance(input: MaintenanceInput) -> Result<ValidatedMaintenance, ApiError> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.len() > 150 {
        return Err(ApiError::Validation(
            "maintenance window name must be between 1 and 150 characters".to_string(),
        ));
    }

    let timezone = input.timezone.trim().to_string();
    if timezone.is_empty() || timezone.len() > 64 {
        return Err(ApiError::Validation(
            "timezone must be between 1 and 64 characters".to_string(),
        ));
    }

    if input.is_recurring {
        let raw_cron = input
            .cron_expression
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::Validation(
                    "cron_expression is required for recurring maintenance windows".to_string(),
                )
            })?;
        let fields: Vec<&str> = raw_cron.split_whitespace().collect();
        if fields.len() != 5 || raw_cron.len() > 100 {
            return Err(ApiError::Validation(
                "cron_expression must be a valid 5-field cron expression".to_string(),
            ));
        }

        let duration = input.duration_minutes.ok_or_else(|| {
            ApiError::Validation(
                "duration_minutes is required for recurring maintenance windows".to_string(),
            )
        })?;
        if duration <= 0 {
            return Err(ApiError::Validation(
                "duration_minutes must be greater than 0".to_string(),
            ));
        }

        Ok(ValidatedMaintenance {
            name,
            timezone,
            is_recurring: true,
            cron_expression: Some(fields.join(" ")),
            duration_minutes: Some(duration),
            starts_at: None,
            ends_at: None,
            is_active: input.is_active,
        })
    } else {
        let starts_at = input.starts_at.ok_or_else(|| {
            ApiError::Validation(
                "starts_at is required for one-time maintenance windows".to_string(),
            )
        })?;
        let ends_at = input.ends_at.ok_or_else(|| {
            ApiError::Validation("ends_at is required for one-time maintenance windows".to_string())
        })?;
        if ends_at <= starts_at {
            return Err(ApiError::Validation(
                "ends_at must be strictly after starts_at".to_string(),
            ));
        }

        Ok(ValidatedMaintenance {
            name,
            timezone,
            is_recurring: false,
            cron_expression: None,
            duration_minutes: None,
            starts_at: Some(starts_at),
            ends_at: Some(ends_at),
            is_active: input.is_active,
        })
    }
}

fn map_maintenance_row(row: &sqlx::postgres::PgRow) -> Result<MaintenanceWindowResponse, ApiError> {
    Ok(MaintenanceWindowResponse {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        timezone: row.try_get("timezone")?,
        is_recurring: row.try_get("is_recurring")?,
        cron_expression: row.try_get("cron_expression")?,
        duration_minutes: row.try_get("duration_minutes")?,
        starts_at: row.try_get("starts_at")?,
        ends_at: row.try_get("ends_at")?,
        is_active: row.try_get("is_active")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}
