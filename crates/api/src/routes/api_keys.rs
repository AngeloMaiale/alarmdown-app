use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use domain::{ApiScope, Role};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::extractor::OrgAuth, error::ApiError, security::tokens::generate_api_key, state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    pub scopes: Vec<ApiScope>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct CreateApiKeyResponse {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub api_key: String,
    pub scopes: Vec<ApiScope>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ApiKeySummary {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<ApiScope>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// `POST /api/v1/api-keys` — crea una API Key por organización devolviendo el secreto una sola vez.
pub async fn create_api_key(
    State(state): State<AppState>,
    auth: OrgAuth,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<CreateApiKeyResponse>), ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let name = req.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(ApiError::Validation(
            "name must be between 1 and 120 characters".to_string(),
        ));
    }
    if req.scopes.is_empty() {
        return Err(ApiError::Validation(
            "at least one scope is required".to_string(),
        ));
    }
    if req.expires_at.is_some_and(|exp| exp <= Utc::now()) {
        return Err(ApiError::Validation(
            "expires_at must be in the future".to_string(),
        ));
    }

    let mut unique_scopes = Vec::new();
    for scope in req.scopes {
        if !unique_scopes.contains(&scope) {
            unique_scopes.push(scope);
        }
    }
    let scope_strings: Vec<String> = unique_scopes
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();

    let (full_key, key_prefix, key_hash) = generate_api_key();

    let row = sqlx::query(
        "INSERT INTO api_keys (organization_id, created_by, name, key_prefix, key_hash, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, created_at",
    )
    .bind(auth.organization_id)
    .bind(auth.user_id())
    .bind(name)
    .bind(&key_prefix)
    .bind(&key_hash)
    .bind(&scope_strings)
    .bind(req.expires_at)
    .fetch_one(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateApiKeyResponse {
            id: row.try_get("id")?,
            name: name.to_string(),
            key_prefix,
            api_key: full_key,
            scopes: unique_scopes,
            expires_at: req.expires_at,
            created_at: row.try_get("created_at")?,
        }),
    ))
}

/// `GET /api/v1/api-keys` — lista metadatos de las API Keys de la organización.
pub async fn list_api_keys(
    State(state): State<AppState>,
    auth: OrgAuth,
) -> Result<Json<Vec<ApiKeySummary>>, ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let rows = sqlx::query(
        "SELECT id, name, key_prefix, scopes, expires_at, last_used_at, revoked_at, created_at
         FROM api_keys
         WHERE organization_id = $1
         ORDER BY created_at DESC",
    )
    .bind(auth.organization_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let raw_scopes: Vec<String> = row.try_get("scopes")?;
        let mut scopes = Vec::with_capacity(raw_scopes.len());
        for raw_scope in raw_scopes {
            let scope = raw_scope
                .parse::<ApiScope>()
                .map_err(|msg| ApiError::Internal(msg.into()))?;
            scopes.push(scope);
        }

        items.push(ApiKeySummary {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            key_prefix: row.try_get("key_prefix")?,
            scopes,
            expires_at: row.try_get("expires_at")?,
            last_used_at: row.try_get("last_used_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
        });
    }

    Ok(Json(items))
}

/// `DELETE /api/v1/api-keys/{id}` — revoca una API Key de la organización.
pub async fn revoke_api_key(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(api_key_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let row = sqlx::query(
        "UPDATE api_keys
         SET revoked_at = NOW()
         WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(api_key_id)
    .bind(auth.organization_id)
    .fetch_optional(&state.db)
    .await?;

    if row.is_none() {
        return Err(ApiError::NotFound("active API key not found".to_string()));
    }

    Ok(StatusCode::NO_CONTENT)
}
