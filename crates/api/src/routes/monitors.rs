use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use domain::{ApiScope, CheckStatus, HttpMethod, MonitorStatus, Role};
use http::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    auth::extractor::OrgAuth,
    error::ApiError,
    pagination::{CheckCursor, CursorPage, resolve_page_limit},
    security::ssrf::validate_target_url,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct CreateMonitorRequest {
    pub name: String,
    pub url: String,
    pub method: Option<HttpMethod>,
    pub headers: Option<BTreeMap<String, String>>,
    pub body: Option<String>,
    pub follow_redirects: Option<bool>,
    pub expected_status_codes: Option<Vec<i32>>,
    pub keyword: Option<String>,
    pub keyword_should_exist: Option<bool>,
    pub verify_ssl: Option<bool>,
    pub interval_seconds: Option<i32>,
    pub timeout_ms: Option<i32>,
    pub degraded_threshold_ms: Option<i32>,
    pub confirmation_retries: Option<i32>,
    pub recovery_threshold: Option<i32>,
    pub failure_region_threshold: Option<i32>,
    pub regions: Option<Vec<String>>,
    pub notify_all_channels: Option<bool>,
    pub alert_channel_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMonitorRequest {
    pub name: Option<String>,
    pub url: Option<String>,
    pub method: Option<HttpMethod>,
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub body: Option<Option<String>>,
    pub follow_redirects: Option<bool>,
    pub expected_status_codes: Option<Vec<i32>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub keyword: Option<Option<String>>,
    pub keyword_should_exist: Option<bool>,
    pub verify_ssl: Option<bool>,
    pub interval_seconds: Option<i32>,
    pub timeout_ms: Option<i32>,
    pub degraded_threshold_ms: Option<i32>,
    pub confirmation_retries: Option<i32>,
    pub recovery_threshold: Option<i32>,
    pub failure_region_threshold: Option<i32>,
    pub regions: Option<Vec<String>>,
    pub notify_all_channels: Option<bool>,
    pub alert_channel_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Serialize)]
pub struct MonitorResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub url: String,
    pub method: HttpMethod,
    pub headers: serde_json::Value,
    pub body: Option<String>,
    pub follow_redirects: bool,
    pub expected_status_codes: Vec<i32>,
    pub keyword: Option<String>,
    pub keyword_should_exist: bool,
    pub verify_ssl: bool,
    pub interval_seconds: i32,
    pub timeout_ms: i32,
    pub degraded_threshold_ms: i32,
    pub confirmation_retries: i32,
    pub recovery_threshold: i32,
    pub failure_region_threshold: i32,
    pub regions: Vec<String>,
    pub notify_all_channels: bool,
    pub alert_channel_ids: Vec<Uuid>,
    pub current_status: MonitorStatus,
    pub consecutive_successes: i32,
    pub consecutive_failures: i32,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub next_check_at: DateTime<Utc>,
    pub last_status_change_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ChecksQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct CheckResultResponse {
    pub id: i64,
    pub monitor_id: Uuid,
    pub region: String,
    pub checked_at: DateTime<Utc>,
    pub status: CheckStatus,
    pub status_code: Option<i16>,
    pub response_time_ms: i32,
    pub error_message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IncidentsQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct IncidentResponse {
    pub id: Uuid,
    pub monitor_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub cause: String,
}

struct ValidatedMonitor {
    name: String,
    url: String,
    method: HttpMethod,
    headers: serde_json::Value,
    body: Option<String>,
    follow_redirects: bool,
    expected_status_codes: Vec<i32>,
    keyword: Option<String>,
    keyword_should_exist: bool,
    verify_ssl: bool,
    interval_seconds: i32,
    timeout_ms: i32,
    degraded_threshold_ms: i32,
    confirmation_retries: i32,
    recovery_threshold: i32,
    failure_region_threshold: i32,
    regions: Vec<String>,
    notify_all_channels: bool,
    alert_channel_ids: Vec<Uuid>,
}

/// `POST /api/v1/monitors` — crea un monitor validando SSRF, reglas HTTP y canales de alerta.
pub async fn create_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Json(req): Json<CreateMonitorRequest>,
) -> Result<(StatusCode, Json<MonitorResponse>), ApiError> {
    auth.authorize(Role::Worker, ApiScope::MonitorsWrite)?;

    let headers_val =
        serde_json::to_value(req.headers.unwrap_or_default()).map_err(ApiError::internal)?;
    let validated = validate_monitor_fields(
        MonitorInput {
            name: req.name,
            url: req.url,
            method: req.method.unwrap_or(HttpMethod::Get),
            headers: headers_val,
            body: req.body,
            follow_redirects: req.follow_redirects.unwrap_or(true),
            expected_status_codes: req.expected_status_codes.unwrap_or_else(|| vec![200]),
            keyword: req.keyword,
            keyword_should_exist: req.keyword_should_exist.unwrap_or(true),
            verify_ssl: req.verify_ssl.unwrap_or(true),
            interval_seconds: req.interval_seconds.unwrap_or(60),
            timeout_ms: req.timeout_ms.unwrap_or(10_000),
            degraded_threshold_ms: req.degraded_threshold_ms.unwrap_or(2_000),
            confirmation_retries: req.confirmation_retries.unwrap_or(1),
            recovery_threshold: req.recovery_threshold.unwrap_or(2),
            failure_region_threshold: req.failure_region_threshold.unwrap_or(1),
            regions: req.regions.unwrap_or_else(|| vec!["us-east-1".to_string()]),
            notify_all_channels: req.notify_all_channels.unwrap_or(true),
            alert_channel_ids: req.alert_channel_ids.unwrap_or_default(),
        },
        state.allow_private_monitor_targets,
    )?;

    let mut tx = state.db.begin().await?;

    verify_org_alert_channels(&mut tx, auth.organization_id, &validated.alert_channel_ids).await?;

    let row = sqlx::query(
        "INSERT INTO monitors (
            organization_id, name, url, method, headers, body, follow_redirects,
            expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels
        )
        VALUES (
            $1, $2, $3, $4::text::http_method, $5, $6, $7,
            $8, $9, $10, $11,
            $12, $13, $14,
            $15, $16, $17,
            $18, $19
        )
        RETURNING
            id, organization_id, name, url, method::text AS method, headers, body,
            follow_redirects, expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels,
            current_status::text AS current_status,
            consecutive_successes, consecutive_failures,
            last_checked_at, next_check_at, last_status_change_at,
            created_at, updated_at",
    )
    .bind(auth.organization_id)
    .bind(&validated.name)
    .bind(&validated.url)
    .bind(validated.method.as_str())
    .bind(&validated.headers)
    .bind(&validated.body)
    .bind(validated.follow_redirects)
    .bind(&validated.expected_status_codes)
    .bind(&validated.keyword)
    .bind(validated.keyword_should_exist)
    .bind(validated.verify_ssl)
    .bind(validated.interval_seconds)
    .bind(validated.timeout_ms)
    .bind(validated.degraded_threshold_ms)
    .bind(validated.confirmation_retries)
    .bind(validated.recovery_threshold)
    .bind(validated.failure_region_threshold)
    .bind(&validated.regions)
    .bind(validated.notify_all_channels)
    .fetch_one(&mut *tx)
    .await?;

    let monitor_id: Uuid = row.try_get("id")?;
    let channel_ids = if validated.notify_all_channels {
        Vec::new()
    } else {
        replace_monitor_channels(&mut tx, monitor_id, &validated.alert_channel_ids).await?;
        validated.alert_channel_ids
    };

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(map_monitor_row(&row, channel_ids)?),
    ))
}

/// `GET /api/v1/monitors` — lista los monitores de la organización.
pub async fn list_monitors(
    State(state): State<AppState>,
    auth: OrgAuth,
) -> Result<Json<Vec<MonitorResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::MonitorsRead)?;

    let rows = sqlx::query(
        "SELECT
            m.id, m.organization_id, m.name, m.url, m.method::text AS method, m.headers, m.body,
            m.follow_redirects, m.expected_status_codes, m.keyword, m.keyword_should_exist, m.verify_ssl,
            m.interval_seconds, m.timeout_ms, m.degraded_threshold_ms,
            m.confirmation_retries, m.recovery_threshold, m.failure_region_threshold,
            m.regions, m.notify_all_channels,
            m.current_status::text AS current_status,
            m.consecutive_successes, m.consecutive_failures,
            m.last_checked_at, m.next_check_at, m.last_status_change_at,
            m.created_at, m.updated_at,
            COALESCE(
                ARRAY(
                    SELECT mac.alert_channel_id
                    FROM monitor_alert_channels mac
                    WHERE mac.monitor_id = m.id
                    ORDER BY mac.created_at ASC
                ),
                ARRAY[]::uuid[]
            ) AS alert_channel_ids
         FROM monitors m
         WHERE m.organization_id = $1
         ORDER BY m.created_at DESC",
    )
    .bind(auth.organization_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let channel_ids: Vec<Uuid> = row.try_get("alert_channel_ids")?;
        items.push(map_monitor_row(&row, channel_ids)?);
    }

    Ok(Json(items))
}

/// `GET /api/v1/monitors/{id}` — obtiene el detalle de un monitor de la organización.
pub async fn get_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
) -> Result<Json<MonitorResponse>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::MonitorsRead)?;

    let row = sqlx::query(
        "SELECT
            m.id, m.organization_id, m.name, m.url, m.method::text AS method, m.headers, m.body,
            m.follow_redirects, m.expected_status_codes, m.keyword, m.keyword_should_exist, m.verify_ssl,
            m.interval_seconds, m.timeout_ms, m.degraded_threshold_ms,
            m.confirmation_retries, m.recovery_threshold, m.failure_region_threshold,
            m.regions, m.notify_all_channels,
            m.current_status::text AS current_status,
            m.consecutive_successes, m.consecutive_failures,
            m.last_checked_at, m.next_check_at, m.last_status_change_at,
            m.created_at, m.updated_at,
            COALESCE(
                ARRAY(
                    SELECT mac.alert_channel_id
                    FROM monitor_alert_channels mac
                    WHERE mac.monitor_id = m.id
                    ORDER BY mac.created_at ASC
                ),
                ARRAY[]::uuid[]
            ) AS alert_channel_ids
         FROM monitors m
         WHERE m.id = $1 AND m.organization_id = $2",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    };

    let channel_ids: Vec<Uuid> = row.try_get("alert_channel_ids")?;
    Ok(Json(map_monitor_row(&row, channel_ids)?))
}

/// `PATCH /api/v1/monitors/{id}` — actualiza parcialmente el monitor revalidando invariantes.
pub async fn update_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
    Json(req): Json<UpdateMonitorRequest>,
) -> Result<Json<MonitorResponse>, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MonitorsWrite)?;

    let mut tx = state.db.begin().await?;

    let existing = sqlx::query(
        "SELECT
            name, url, method::text AS method, headers, body,
            follow_redirects, expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels
         FROM monitors
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(existing) = existing else {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    };

    let existing_channel_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT alert_channel_id FROM monitor_alert_channels WHERE monitor_id = $1 ORDER BY created_at ASC",
    )
    .bind(monitor_id)
    .fetch_all(&mut *tx)
    .await?;

    let cur_method: HttpMethod = existing
        .try_get::<String, _>("method")?
        .parse()
        .map_err(|msg: String| ApiError::Internal(msg.into()))?;

    let merged_headers = match req.headers {
        Some(h) => serde_json::to_value(h).map_err(ApiError::internal)?,
        None => existing.try_get("headers")?,
    };

    let merged = MonitorInput {
        name: req.name.unwrap_or(existing.try_get("name")?),
        url: req.url.unwrap_or(existing.try_get("url")?),
        method: req.method.unwrap_or(cur_method),
        headers: merged_headers,
        body: req.body.unwrap_or(existing.try_get("body")?),
        follow_redirects: req
            .follow_redirects
            .unwrap_or(existing.try_get("follow_redirects")?),
        expected_status_codes: req
            .expected_status_codes
            .unwrap_or(existing.try_get("expected_status_codes")?),
        keyword: req.keyword.unwrap_or(existing.try_get("keyword")?),
        keyword_should_exist: req
            .keyword_should_exist
            .unwrap_or(existing.try_get("keyword_should_exist")?),
        verify_ssl: req.verify_ssl.unwrap_or(existing.try_get("verify_ssl")?),
        interval_seconds: req
            .interval_seconds
            .unwrap_or(existing.try_get("interval_seconds")?),
        timeout_ms: req.timeout_ms.unwrap_or(existing.try_get("timeout_ms")?),
        degraded_threshold_ms: req
            .degraded_threshold_ms
            .unwrap_or(existing.try_get("degraded_threshold_ms")?),
        confirmation_retries: req
            .confirmation_retries
            .unwrap_or(existing.try_get("confirmation_retries")?),
        recovery_threshold: req
            .recovery_threshold
            .unwrap_or(existing.try_get("recovery_threshold")?),
        failure_region_threshold: req
            .failure_region_threshold
            .unwrap_or(existing.try_get("failure_region_threshold")?),
        regions: req.regions.unwrap_or(existing.try_get("regions")?),
        notify_all_channels: req
            .notify_all_channels
            .unwrap_or(existing.try_get("notify_all_channels")?),
        alert_channel_ids: req.alert_channel_ids.unwrap_or(existing_channel_ids),
    };

    let validated = validate_monitor_fields(merged, state.allow_private_monitor_targets)?;
    verify_org_alert_channels(&mut tx, auth.organization_id, &validated.alert_channel_ids).await?;

    let updated = sqlx::query(
        "UPDATE monitors
         SET
            name = $3,
            url = $4,
            method = $5::text::http_method,
            headers = $6,
            body = $7,
            follow_redirects = $8,
            expected_status_codes = $9,
            keyword = $10,
            keyword_should_exist = $11,
            verify_ssl = $12,
            interval_seconds = $13,
            timeout_ms = $14,
            degraded_threshold_ms = $15,
            confirmation_retries = $16,
            recovery_threshold = $17,
            failure_region_threshold = $18,
            regions = $19,
            notify_all_channels = $20
         WHERE id = $1 AND organization_id = $2
         RETURNING
            id, organization_id, name, url, method::text AS method, headers, body,
            follow_redirects, expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels,
            current_status::text AS current_status,
            consecutive_successes, consecutive_failures,
            last_checked_at, next_check_at, last_status_change_at,
            created_at, updated_at",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .bind(&validated.name)
    .bind(&validated.url)
    .bind(validated.method.as_str())
    .bind(&validated.headers)
    .bind(&validated.body)
    .bind(validated.follow_redirects)
    .bind(&validated.expected_status_codes)
    .bind(&validated.keyword)
    .bind(validated.keyword_should_exist)
    .bind(validated.verify_ssl)
    .bind(validated.interval_seconds)
    .bind(validated.timeout_ms)
    .bind(validated.degraded_threshold_ms)
    .bind(validated.confirmation_retries)
    .bind(validated.recovery_threshold)
    .bind(validated.failure_region_threshold)
    .bind(&validated.regions)
    .bind(validated.notify_all_channels)
    .fetch_one(&mut *tx)
    .await?;

    let channel_ids = if validated.notify_all_channels {
        replace_monitor_channels(&mut tx, monitor_id, &[]).await?;
        Vec::new()
    } else {
        replace_monitor_channels(&mut tx, monitor_id, &validated.alert_channel_ids).await?;
        validated.alert_channel_ids
    };

    tx.commit().await?;

    Ok(Json(map_monitor_row(&updated, channel_ids)?))
}

/// `DELETE /api/v1/monitors/{id}` — elimina un monitor de la organización.
pub async fn delete_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MonitorsWrite)?;

    let row = sqlx::query(
        "DELETE FROM monitors
         WHERE id = $1 AND organization_id = $2
         RETURNING id",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    if row.is_none() {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/monitors/{id}/pause` — detiene manualmente las ejecuciones del monitor.
pub async fn pause_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
) -> Result<Json<MonitorResponse>, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MonitorsWrite)?;

    let row = sqlx::query(
        "UPDATE monitors
         SET
            current_status = 'PAUSED',
            last_status_change_at = CASE
                WHEN current_status <> 'PAUSED' THEN NOW()
                ELSE last_status_change_at
            END
         WHERE id = $1 AND organization_id = $2
         RETURNING
            id, organization_id, name, url, method::text AS method, headers, body,
            follow_redirects, expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels,
            current_status::text AS current_status,
            consecutive_successes, consecutive_failures,
            last_checked_at, next_check_at, last_status_change_at,
            created_at, updated_at",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    };

    let channel_ids = fetch_monitor_channel_ids(&state.db, monitor_id).await?;
    Ok(Json(map_monitor_row(&row, channel_ids)?))
}

/// `POST /api/v1/monitors/{id}/resume` — reanuda un monitor pausado reiniciando a `PENDING`.
pub async fn resume_monitor(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
) -> Result<Json<MonitorResponse>, ApiError> {
    auth.authorize(Role::Worker, ApiScope::MonitorsWrite)?;

    let mut tx = state.db.begin().await?;

    let status_row = sqlx::query(
        "SELECT current_status::text AS current_status
         FROM monitors
         WHERE id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(status_row) = status_row else {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    };

    let status_str: String = status_row.try_get("current_status")?;
    if status_str != MonitorStatus::Paused.as_str() {
        return Err(ApiError::Conflict("monitor is not paused".to_string()));
    }

    let updated = sqlx::query(
        "UPDATE monitors
         SET
            current_status = 'PENDING',
            consecutive_successes = 0,
            consecutive_failures = 0,
            next_check_at = NOW(),
            last_status_change_at = NOW()
         WHERE id = $1 AND organization_id = $2
         RETURNING
            id, organization_id, name, url, method::text AS method, headers, body,
            follow_redirects, expected_status_codes, keyword, keyword_should_exist, verify_ssl,
            interval_seconds, timeout_ms, degraded_threshold_ms,
            confirmation_retries, recovery_threshold, failure_region_threshold,
            regions, notify_all_channels,
            current_status::text AS current_status,
            consecutive_successes, consecutive_failures,
            last_checked_at, next_check_at, last_status_change_at,
            created_at, updated_at",
    )
    .bind(monitor_id)
    .bind(auth.organization_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    let channel_ids = fetch_monitor_channel_ids(&state.db, monitor_id).await?;
    Ok(Json(map_monitor_row(&updated, channel_ids)?))
}

/// `GET /api/v1/monitors/{id}/checks` — historial paginado por cursor compuesto `(checked_at, id)`.
pub async fn list_monitor_checks(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
    Query(query): Query<ChecksQuery>,
) -> Result<Json<CursorPage<CheckResultResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::ChecksRead)?;
    ensure_monitor_in_org(&state.db, monitor_id, auth.organization_id).await?;

    let limit = resolve_page_limit(query.limit)?;
    let fetch_limit = limit + 1;

    let rows = match query.cursor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_cursor) => {
            let cursor = CheckCursor::decode(raw_cursor)?;
            sqlx::query(
                "SELECT id, monitor_id, region, checked_at, status::text AS status, status_code, response_time_ms, error_message
                 FROM check_results
                 WHERE monitor_id = $1 AND (checked_at, id) < ($2, $3)
                 ORDER BY checked_at DESC, id DESC
                 LIMIT $4",
            )
            .bind(monitor_id)
            .bind(cursor.checked_at)
            .bind(cursor.id)
            .bind(fetch_limit)
            .fetch_all(&state.db)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT id, monitor_id, region, checked_at, status::text AS status, status_code, response_time_ms, error_message
                 FROM check_results
                 WHERE monitor_id = $1
                 ORDER BY checked_at DESC, id DESC
                 LIMIT $2",
            )
            .bind(monitor_id)
            .bind(fetch_limit)
            .fetch_all(&state.db)
            .await?
        }
    };

    let has_more = rows.len() > limit as usize;
    let take_count = if has_more { limit as usize } else { rows.len() };

    let mut items = Vec::with_capacity(take_count);
    for row in rows.into_iter().take(take_count) {
        let status_str: String = row.try_get("status")?;
        let status: CheckStatus = status_str
            .parse()
            .map_err(|msg: String| ApiError::Internal(msg.into()))?;
        items.push(CheckResultResponse {
            id: row.try_get("id")?,
            monitor_id: row.try_get("monitor_id")?,
            region: row.try_get("region")?,
            checked_at: row.try_get("checked_at")?,
            status,
            status_code: row.try_get("status_code")?,
            response_time_ms: row.try_get("response_time_ms")?,
            error_message: row.try_get("error_message")?,
        });
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|last| {
                CheckCursor {
                    checked_at: last.checked_at,
                    id: last.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(Json(CursorPage {
        items,
        next_cursor,
        has_more,
    }))
}

/// `GET /api/v1/monitors/{id}/incidents` — lista los incidentes del monitor ordenados por inicio descendente.
pub async fn list_monitor_incidents(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(monitor_id): Path<Uuid>,
    Query(query): Query<IncidentsQuery>,
) -> Result<Json<Vec<IncidentResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::IncidentsRead)?;
    ensure_monitor_in_org(&state.db, monitor_id, auth.organization_id).await?;

    let limit = resolve_page_limit(query.limit)?;

    let rows = sqlx::query(
        "SELECT id, monitor_id, started_at, resolved_at, cause
         FROM incidents
         WHERE monitor_id = $1
         ORDER BY started_at DESC
         LIMIT $2",
    )
    .bind(monitor_id)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(IncidentResponse {
            id: row.try_get("id")?,
            monitor_id: row.try_get("monitor_id")?,
            started_at: row.try_get("started_at")?,
            resolved_at: row.try_get("resolved_at")?,
            cause: row.try_get("cause")?,
        });
    }

    Ok(Json(items))
}

struct MonitorInput {
    name: String,
    url: String,
    method: HttpMethod,
    headers: serde_json::Value,
    body: Option<String>,
    follow_redirects: bool,
    expected_status_codes: Vec<i32>,
    keyword: Option<String>,
    keyword_should_exist: bool,
    verify_ssl: bool,
    interval_seconds: i32,
    timeout_ms: i32,
    degraded_threshold_ms: i32,
    confirmation_retries: i32,
    recovery_threshold: i32,
    failure_region_threshold: i32,
    regions: Vec<String>,
    notify_all_channels: bool,
    alert_channel_ids: Vec<Uuid>,
}

fn validate_monitor_fields(
    input: MonitorInput,
    allow_private_targets: bool,
) -> Result<ValidatedMonitor, ApiError> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.len() > 150 {
        return Err(ApiError::Validation(
            "monitor name must be between 1 and 150 characters".to_string(),
        ));
    }

    let url = validate_target_url(&input.url, allow_private_targets)?;

    let keyword = match input.keyword {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::Validation(
                    "keyword cannot be empty when provided".to_string(),
                ));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    if keyword.is_some() && input.method == HttpMethod::Head {
        return Err(ApiError::Validation(
            "keyword validation cannot be used with HEAD method".to_string(),
        ));
    }

    if input.expected_status_codes.is_empty() {
        return Err(ApiError::Validation(
            "expected_status_codes must contain at least one HTTP status code".to_string(),
        ));
    }
    let mut unique_codes = Vec::new();
    for code in input.expected_status_codes {
        if !(100..=599).contains(&code) {
            return Err(ApiError::Validation(format!(
                "invalid HTTP status code in expected_status_codes: {code}"
            )));
        }
        if !unique_codes.contains(&code) {
            unique_codes.push(code);
        }
    }

    if input.interval_seconds < 10 {
        return Err(ApiError::Validation(
            "interval_seconds must be at least 10".to_string(),
        ));
    }
    if !(1..=60_000).contains(&input.timeout_ms) {
        return Err(ApiError::Validation(
            "timeout_ms must be between 1 and 60000".to_string(),
        ));
    }
    if input.degraded_threshold_ms < 1 {
        return Err(ApiError::Validation(
            "degraded_threshold_ms must be greater than 0".to_string(),
        ));
    }
    if input.confirmation_retries < 0 {
        return Err(ApiError::Validation(
            "confirmation_retries cannot be negative".to_string(),
        ));
    }
    if input.recovery_threshold < 1 {
        return Err(ApiError::Validation(
            "recovery_threshold must be at least 1".to_string(),
        ));
    }

    let mut unique_regions = Vec::new();
    for region in input.regions {
        let trimmed = region.trim();
        if trimmed.is_empty() || trimmed.len() > 50 {
            return Err(ApiError::Validation(
                "each region must be between 1 and 50 characters".to_string(),
            ));
        }
        let owned = trimmed.to_string();
        if !unique_regions.contains(&owned) {
            unique_regions.push(owned);
        }
    }
    if unique_regions.is_empty() {
        return Err(ApiError::Validation(
            "regions must contain at least one region".to_string(),
        ));
    }

    if input.failure_region_threshold < 1
        || input.failure_region_threshold > unique_regions.len() as i32
    {
        return Err(ApiError::Validation(
            "failure_region_threshold must be between 1 and the number of configured regions"
                .to_string(),
        ));
    }

    let mut unique_channels = Vec::new();
    for channel_id in input.alert_channel_ids {
        if !unique_channels.contains(&channel_id) {
            unique_channels.push(channel_id);
        }
    }

    Ok(ValidatedMonitor {
        name,
        url,
        method: input.method,
        headers: input.headers,
        body: input.body,
        follow_redirects: input.follow_redirects,
        expected_status_codes: unique_codes,
        keyword,
        keyword_should_exist: input.keyword_should_exist,
        verify_ssl: input.verify_ssl,
        interval_seconds: input.interval_seconds,
        timeout_ms: input.timeout_ms,
        degraded_threshold_ms: input.degraded_threshold_ms,
        confirmation_retries: input.confirmation_retries,
        recovery_threshold: input.recovery_threshold,
        failure_region_threshold: input.failure_region_threshold,
        regions: unique_regions,
        notify_all_channels: input.notify_all_channels,
        alert_channel_ids: unique_channels,
    })
}

async fn verify_org_alert_channels(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    channel_ids: &[Uuid],
) -> Result<(), ApiError> {
    if channel_ids.is_empty() {
        return Ok(());
    }

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alert_channels WHERE organization_id = $1 AND id = ANY($2)",
    )
    .bind(organization_id)
    .bind(channel_ids)
    .fetch_one(&mut **tx)
    .await?;

    if count as usize != channel_ids.len() {
        return Err(ApiError::Validation(
            "one or more alert_channel_ids do not belong to the organization".to_string(),
        ));
    }
    Ok(())
}

async fn replace_monitor_channels(
    tx: &mut Transaction<'_, Postgres>,
    monitor_id: Uuid,
    channel_ids: &[Uuid],
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM monitor_alert_channels WHERE monitor_id = $1")
        .bind(monitor_id)
        .execute(&mut **tx)
        .await?;

    for channel_id in channel_ids {
        sqlx::query(
            "INSERT INTO monitor_alert_channels (monitor_id, alert_channel_id) VALUES ($1, $2)",
        )
        .bind(monitor_id)
        .bind(channel_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn fetch_monitor_channel_ids(
    db: &sqlx::PgPool,
    monitor_id: Uuid,
) -> Result<Vec<Uuid>, ApiError> {
    let ids = sqlx::query_scalar(
        "SELECT alert_channel_id FROM monitor_alert_channels WHERE monitor_id = $1 ORDER BY created_at ASC",
    )
    .bind(monitor_id)
    .fetch_all(db)
    .await?;
    Ok(ids)
}

async fn ensure_monitor_in_org(
    db: &sqlx::PgPool,
    monitor_id: Uuid,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM monitors WHERE id = $1 AND organization_id = $2")
            .bind(monitor_id)
            .bind(organization_id)
            .fetch_optional(db)
            .await?;

    if exists.is_none() {
        return Err(ApiError::NotFound("monitor not found".to_string()));
    }
    Ok(())
}

fn map_monitor_row(
    row: &sqlx::postgres::PgRow,
    alert_channel_ids: Vec<Uuid>,
) -> Result<MonitorResponse, ApiError> {
    let method: HttpMethod = row
        .try_get::<String, _>("method")?
        .parse()
        .map_err(|msg: String| ApiError::Internal(msg.into()))?;
    let current_status: MonitorStatus = row
        .try_get::<String, _>("current_status")?
        .parse()
        .map_err(|msg: String| ApiError::Internal(msg.into()))?;

    Ok(MonitorResponse {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        url: row.try_get("url")?,
        method,
        headers: row.try_get("headers")?,
        body: row.try_get("body")?,
        follow_redirects: row.try_get("follow_redirects")?,
        expected_status_codes: row.try_get("expected_status_codes")?,
        keyword: row.try_get("keyword")?,
        keyword_should_exist: row.try_get("keyword_should_exist")?,
        verify_ssl: row.try_get("verify_ssl")?,
        interval_seconds: row.try_get("interval_seconds")?,
        timeout_ms: row.try_get("timeout_ms")?,
        degraded_threshold_ms: row.try_get("degraded_threshold_ms")?,
        confirmation_retries: row.try_get("confirmation_retries")?,
        recovery_threshold: row.try_get("recovery_threshold")?,
        failure_region_threshold: row.try_get("failure_region_threshold")?,
        regions: row.try_get("regions")?,
        notify_all_channels: row.try_get("notify_all_channels")?,
        alert_channel_ids,
        current_status,
        consecutive_successes: row.try_get("consecutive_successes")?,
        consecutive_failures: row.try_get("consecutive_failures")?,
        last_checked_at: row.try_get("last_checked_at")?,
        next_check_at: row.try_get("next_check_at")?,
        last_status_change_at: row.try_get("last_status_change_at")?,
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
