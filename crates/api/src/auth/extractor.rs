use axum::extract::FromRequestParts;
use chrono::{DateTime, Utc};
use domain::{ApiScope, Role};
use http::{HeaderMap, header, request::Parts};
use sqlx::Row;
use uuid::Uuid;

use crate::{error::ApiError, security::tokens::sha256_hex, state::AppState};

/// Cabecera HTTP para seleccionar el contexto de organización.
pub const HEADER_ORGANIZATION_ID: &str = "x-organization-id";

/// Cabecera HTTP para autenticación por API Key de organización.
pub const HEADER_API_KEY: &str = "x-api-key";

/// Usuario autenticado mediante Access Token JWT (EdDSA).
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub email: String,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers)?
            .ok_or_else(|| ApiError::Unauthorized("missing bearer token".to_string()))?;
        let claims = state.jwt.verify_access_token(token)?;
        Ok(Self {
            user_id: claims.sub,
            email: claims.email,
        })
    }
}

/// Identidad autenticada dentro de una organización (usuario JWT o API Key).
#[derive(Debug, Clone)]
pub enum OrgPrincipal {
    User {
        user_id: Uuid,
        email: String,
        role: Role,
    },
    ApiKey {
        api_key_id: Uuid,
        scopes: Vec<ApiScope>,
    },
}

/// Contexto autenticado y resuelto para endpoints con ámbito de organización.
#[derive(Debug, Clone)]
pub struct OrgAuth {
    pub organization_id: Uuid,
    pub principal: OrgPrincipal,
}

impl OrgAuth {
    /// Verifica si el principal cumple con el rol mínimo (JWT) o el scope requerido (API Key).
    pub fn authorize(&self, min_role: Role, required_scope: ApiScope) -> Result<(), ApiError> {
        match &self.principal {
            OrgPrincipal::User { role, .. } => {
                if role.satisfies(min_role) {
                    Ok(())
                } else {
                    Err(ApiError::Forbidden(format!(
                        "requires at least '{min_role}' role"
                    )))
                }
            }
            OrgPrincipal::ApiKey { scopes, .. } => {
                if scopes.contains(&required_scope) || scopes.contains(&ApiScope::OrgAdmin) {
                    Ok(())
                } else {
                    Err(ApiError::Forbidden(format!(
                        "missing required API key scope '{required_scope}'"
                    )))
                }
            }
        }
    }

    /// Devuelve el `user_id` si el principal corresponde a una sesión JWT.
    pub fn user_id(&self) -> Option<Uuid> {
        match &self.principal {
            OrgPrincipal::User { user_id, .. } => Some(*user_id),
            OrgPrincipal::ApiKey { .. } => None,
        }
    }
}

impl FromRequestParts<AppState> for OrgAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(raw_key) = header_str(&parts.headers, HEADER_API_KEY)? {
            return authenticate_api_key(state, &parts.headers, raw_key).await;
        }

        if let Some(bearer) = extract_bearer_token(&parts.headers)? {
            let claims = state.jwt.verify_access_token(bearer)?;
            let org_id = parse_required_org_header(&parts.headers)?;

            let row = sqlx::query(
                "SELECT role::text AS role
                 FROM organization_members
                 WHERE organization_id = $1 AND user_id = $2",
            )
            .bind(org_id)
            .bind(claims.sub)
            .fetch_optional(&state.db)
            .await?;

            let Some(row) = row else {
                return Err(ApiError::Forbidden(
                    "user is not a member of this organization".to_string(),
                ));
            };

            let role_str: String = row.try_get("role")?;
            let role: Role = role_str
                .parse()
                .map_err(|msg: String| ApiError::Internal(msg.into()))?;

            return Ok(Self {
                organization_id: org_id,
                principal: OrgPrincipal::User {
                    user_id: claims.sub,
                    email: claims.email,
                    role,
                },
            });
        }

        Err(ApiError::Unauthorized(
            "missing authentication credentials".to_string(),
        ))
    }
}

async fn authenticate_api_key(
    state: &AppState,
    headers: &HeaderMap,
    raw_key: &str,
) -> Result<OrgAuth, ApiError> {
    let key_hash = sha256_hex(raw_key.trim());

    let row = sqlx::query(
        "SELECT id, organization_id, scopes, expires_at, revoked_at
         FROM api_keys
         WHERE key_hash = $1",
    )
    .bind(&key_hash)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::Unauthorized("invalid API key".to_string()));
    };

    let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
    if revoked_at.is_some() {
        return Err(ApiError::Unauthorized(
            "API key has been revoked".to_string(),
        ));
    }

    let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at")?;
    if expires_at.is_some_and(|exp| exp <= Utc::now()) {
        return Err(ApiError::Unauthorized("API key has expired".to_string()));
    }

    let api_key_id: Uuid = row.try_get("id")?;
    let org_id: Uuid = row.try_get("organization_id")?;

    if let Some(header_org_raw) = header_str(headers, HEADER_ORGANIZATION_ID)? {
        let header_org = Uuid::parse_str(header_org_raw.trim())
            .map_err(|_| ApiError::BadRequest("invalid X-Organization-Id header".to_string()))?;
        if header_org != org_id {
            return Err(ApiError::Forbidden(
                "API key does not belong to the requested organization".to_string(),
            ));
        }
    }

    let raw_scopes: Vec<String> = row.try_get("scopes")?;
    let mut scopes = Vec::with_capacity(raw_scopes.len());
    for raw_scope in raw_scopes {
        let scope = raw_scope
            .parse::<ApiScope>()
            .map_err(|msg| ApiError::Internal(msg.into()))?;
        scopes.push(scope);
    }

    let _ = sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
        .bind(api_key_id)
        .execute(&state.db)
        .await;

    Ok(OrgAuth {
        organization_id: org_id,
        principal: OrgPrincipal::ApiKey { api_key_id, scopes },
    })
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = value
        .to_str()
        .map_err(|_| ApiError::Unauthorized("invalid Authorization header".to_string()))?;

    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            ApiError::Unauthorized("expected Bearer authorization scheme".to_string())
        })?;

    Ok(Some(token))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ApiError> {
    let Some(value) = headers.get(name) else {
        return Ok(None);
    };
    let s = value
        .to_str()
        .map_err(|_| ApiError::BadRequest(format!("invalid {name} header")))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed))
}

fn parse_required_org_header(headers: &HeaderMap) -> Result<Uuid, ApiError> {
    let raw = header_str(headers, HEADER_ORGANIZATION_ID)?
        .ok_or_else(|| ApiError::BadRequest("missing X-Organization-Id header".to_string()))?;
    Uuid::parse_str(raw)
        .map_err(|_| ApiError::BadRequest("invalid X-Organization-Id header".to_string()))
}
