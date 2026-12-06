use axum::{Json, extract::State};
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::extractor::AuthUser,
    error::ApiError,
    security::{
        password::{hash_password, verify_password},
        tokens::{generate_opaque_token, sha256_hex},
    },
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub full_name: String,
}

#[derive(Debug, Serialize)]
pub struct UserSummary {
    pub id: Uuid,
    pub email: String,
    pub full_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize)]
pub struct UserOrgMembership {
    pub organization_id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub id: Uuid,
    pub email: String,
    pub full_name: String,
    pub created_at: DateTime<Utc>,
    pub organizations: Vec<UserOrgMembership>,
}

/// `POST /api/v1/auth/register` — crea únicamente el usuario (sin organización inicial).
pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<UserSummary>), ApiError> {
    let email = normalize_and_validate_email(&req.email)?;
    let full_name = req.full_name.trim();
    if full_name.is_empty() || full_name.len() > 150 {
        return Err(ApiError::Validation(
            "full_name must be between 1 and 150 characters".to_string(),
        ));
    }
    if req.password.len() < 8 || req.password.len() > 128 {
        return Err(ApiError::Validation(
            "password must be between 8 and 128 characters".to_string(),
        ));
    }

    let password_hash = hash_password(req.password).await?;

    let row = sqlx::query(
        "INSERT INTO users (email, password_hash, full_name)
         VALUES ($1, $2, $3)
         RETURNING id, email, full_name, created_at",
    )
    .bind(&email)
    .bind(&password_hash)
    .bind(full_name)
    .fetch_one(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(UserSummary {
            id: row.try_get("id")?,
            email: row.try_get("email")?,
            full_name: row.try_get("full_name")?,
            created_at: row.try_get("created_at")?,
        }),
    ))
}

/// `POST /api/v1/auth/login` — emite Access Token EdDSA y Refresh Token opaco.
pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || req.password.is_empty() {
        return Err(ApiError::Validation(
            "email and password are required".to_string(),
        ));
    }

    let row = sqlx::query(
        "SELECT id, email, password_hash, is_active
         FROM users
         WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::Unauthorized("invalid credentials".to_string()));
    };

    let is_active: bool = row.try_get("is_active")?;
    let password_hash: String = row.try_get("password_hash")?;
    if !is_active || !verify_password(req.password, password_hash).await? {
        return Err(ApiError::Unauthorized("invalid credentials".to_string()));
    }

    let user_id: Uuid = row.try_get("id")?;
    let user_email: String = row.try_get("email")?;

    let access_token = state.jwt.issue_access_token(user_id, &user_email)?;
    let refresh_token = generate_opaque_token();
    let token_hash = sha256_hex(&refresh_token);
    let family_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::seconds(state.refresh_token_ttl_secs);

    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(&token_hash)
    .bind(family_id)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    Ok(Json(TokenResponse {
        access_token,
        refresh_token,
        token_type: "Bearer",
        expires_in: state.jwt.access_ttl_secs(),
    }))
}

/// `POST /api/v1/auth/refresh` — rota el Refresh Token y revoca la familia completa si detecta reuso.
pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let raw_token = req.refresh_token.trim();
    if raw_token.is_empty() {
        return Err(ApiError::Unauthorized("missing refresh token".to_string()));
    }
    let token_hash = sha256_hex(raw_token);

    let mut tx = state.db.begin().await?;

    let existing = sqlx::query(
        "SELECT id, user_id, family_id, expires_at, revoked_at
         FROM refresh_tokens
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(existing) = existing else {
        return Err(ApiError::Unauthorized("invalid refresh token".to_string()));
    };

    let old_id: Uuid = existing.try_get("id")?;
    let user_id: Uuid = existing.try_get("user_id")?;
    let family_id: Uuid = existing.try_get("family_id")?;
    let expires_at: DateTime<Utc> = existing.try_get("expires_at")?;
    let revoked_at: Option<DateTime<Utc>> = existing.try_get("revoked_at")?;

    if revoked_at.is_some() {
        sqlx::query(
            "UPDATE refresh_tokens
             SET revoked_at = NOW()
             WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Err(ApiError::TokenReuseDetected);
    }

    if expires_at <= Utc::now() {
        return Err(ApiError::Unauthorized("refresh token expired".to_string()));
    }

    let user_row = sqlx::query("SELECT email, is_active FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

    let Some(user_row) = user_row else {
        return Err(ApiError::Unauthorized("user account not found".to_string()));
    };
    let is_active: bool = user_row.try_get("is_active")?;
    if !is_active {
        return Err(ApiError::Unauthorized(
            "user account is inactive".to_string(),
        ));
    }
    let user_email: String = user_row.try_get("email")?;

    let new_refresh_token = generate_opaque_token();
    let new_hash = sha256_hex(&new_refresh_token);
    let new_expires_at = Utc::now() + Duration::seconds(state.refresh_token_ttl_secs);

    let inserted = sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
         VALUES ($1, $2, $3, $4)
         RETURNING id",
    )
    .bind(user_id)
    .bind(&new_hash)
    .bind(family_id)
    .bind(new_expires_at)
    .fetch_one(&mut *tx)
    .await?;

    let new_id: Uuid = inserted.try_get("id")?;

    sqlx::query(
        "UPDATE refresh_tokens
         SET revoked_at = NOW(), replaced_by = $1
         WHERE id = $2",
    )
    .bind(new_id)
    .bind(old_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let access_token = state.jwt.issue_access_token(user_id, &user_email)?;

    Ok(Json(TokenResponse {
        access_token,
        refresh_token: new_refresh_token,
        token_type: "Bearer",
        expires_in: state.jwt.access_ttl_secs(),
    }))
}

/// `POST /api/v1/auth/logout` — revoca el Refresh Token de la sesión actual.
pub async fn logout(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Json(req): Json<LogoutRequest>,
) -> Result<StatusCode, ApiError> {
    let raw_token = req.refresh_token.trim();
    if raw_token.is_empty() {
        return Err(ApiError::Validation(
            "refresh_token is required".to_string(),
        ));
    }
    let token_hash = sha256_hex(raw_token);

    sqlx::query(
        "UPDATE refresh_tokens
         SET revoked_at = NOW()
         WHERE token_hash = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(&token_hash)
    .bind(auth_user.user_id)
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/v1/auth/me` — devuelve el perfil del usuario y sus organizaciones asociadas.
pub async fn me(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> Result<Json<MeResponse>, ApiError> {
    let user_row = sqlx::query(
        "SELECT id, email, full_name, created_at
         FROM users
         WHERE id = $1 AND is_active = TRUE",
    )
    .bind(auth_user.user_id)
    .fetch_optional(&state.db)
    .await?;

    let Some(user_row) = user_row else {
        return Err(ApiError::Unauthorized("user account not found".to_string()));
    };

    let org_rows = sqlx::query(
        "SELECT o.id, o.name, o.slug, m.role::text AS role
         FROM organization_members m
         JOIN organizations o ON o.id = m.organization_id
         WHERE m.user_id = $1
         ORDER BY o.created_at ASC",
    )
    .bind(auth_user.user_id)
    .fetch_all(&state.db)
    .await?;

    let mut organizations = Vec::with_capacity(org_rows.len());
    for row in org_rows {
        organizations.push(UserOrgMembership {
            organization_id: row.try_get("id")?,
            name: row.try_get("name")?,
            slug: row.try_get("slug")?,
            role: row.try_get("role")?,
        });
    }

    Ok(Json(MeResponse {
        id: user_row.try_get("id")?,
        email: user_row.try_get("email")?,
        full_name: user_row.try_get("full_name")?,
        created_at: user_row.try_get("created_at")?,
        organizations,
    }))
}

fn normalize_and_validate_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_ascii_lowercase();
    let Some((local, domain_part)) = email.split_once('@') else {
        return Err(ApiError::Validation("invalid email format".to_string()));
    };
    if local.is_empty() || domain_part.is_empty() || !domain_part.contains('.') || email.len() > 255
    {
        return Err(ApiError::Validation("invalid email format".to_string()));
    }
    Ok(email)
}
