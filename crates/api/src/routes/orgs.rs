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
    auth::extractor::{AuthUser, OrgAuth},
    error::ApiError,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct CreateOrgRequest {
    pub name: String,
    pub slug: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OrganizationResponse {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: Role,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct OrgMemberResponse {
    pub user_id: Uuid,
    pub email: String,
    pub full_name: String,
    pub role: Role,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct AddMemberRequest {
    pub email: String,
    pub role: Role,
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberRoleRequest {
    pub role: Role,
}

/// `POST /api/v1/orgs` — crea una organización y asigna al creador como `owner`.
pub async fn create_org(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Json(req): Json<CreateOrgRequest>,
) -> Result<(StatusCode, Json<OrganizationResponse>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(ApiError::Validation(
            "organization name must be between 1 and 120 characters".to_string(),
        ));
    }

    let slug = match &req.slug {
        Some(raw) if !raw.trim().is_empty() => validate_slug(raw)?,
        _ => derive_slug(name)?,
    };

    let mut tx = state.db.begin().await?;

    let org_row = sqlx::query(
        "INSERT INTO organizations (name, slug)
         VALUES ($1, $2)
         RETURNING id, name, slug, created_at",
    )
    .bind(name)
    .bind(&slug)
    .fetch_one(&mut *tx)
    .await?;

    let org_id: Uuid = org_row.try_get("id")?;

    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, 'owner')",
    )
    .bind(org_id)
    .bind(auth_user.user_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(OrganizationResponse {
            id: org_id,
            name: org_row.try_get("name")?,
            slug: org_row.try_get("slug")?,
            role: Role::Owner,
            created_at: org_row.try_get("created_at")?,
        }),
    ))
}

/// `GET /api/v1/orgs` — lista las organizaciones del usuario autenticado.
pub async fn list_orgs(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> Result<Json<Vec<OrganizationResponse>>, ApiError> {
    let rows = sqlx::query(
        "SELECT o.id, o.name, o.slug, m.role::text AS role, o.created_at
         FROM organization_members m
         JOIN organizations o ON o.id = m.organization_id
         WHERE m.user_id = $1
         ORDER BY o.created_at ASC",
    )
    .bind(auth_user.user_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let role_str: String = row.try_get("role")?;
        let role: Role = role_str
            .parse()
            .map_err(|msg: String| ApiError::Internal(msg.into()))?;
        items.push(OrganizationResponse {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            slug: row.try_get("slug")?,
            role,
            created_at: row.try_get("created_at")?,
        });
    }

    Ok(Json(items))
}

/// `GET /api/v1/orgs/members` — lista los miembros de la organización (`X-Organization-Id`).
pub async fn list_members(
    State(state): State<AppState>,
    auth: OrgAuth,
) -> Result<Json<Vec<OrgMemberResponse>>, ApiError> {
    auth.authorize(Role::Viewer, ApiScope::OrgAdmin)?;

    let rows = sqlx::query(
        "SELECT u.id, u.email, u.full_name, m.role::text AS role, m.joined_at
         FROM organization_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1
         ORDER BY m.joined_at ASC",
    )
    .bind(auth.organization_id)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let role_str: String = row.try_get("role")?;
        let role: Role = role_str
            .parse()
            .map_err(|msg: String| ApiError::Internal(msg.into()))?;
        items.push(OrgMemberResponse {
            user_id: row.try_get("id")?,
            email: row.try_get("email")?,
            full_name: row.try_get("full_name")?,
            role,
            joined_at: row.try_get("joined_at")?,
        });
    }

    Ok(Json(items))
}

/// `POST /api/v1/orgs/members` — asocia un usuario existente a la organización con un rol.
pub async fn add_member(
    State(state): State<AppState>,
    auth: OrgAuth,
    Json(req): Json<AddMemberRequest>,
) -> Result<(StatusCode, Json<OrgMemberResponse>), ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err(ApiError::Validation("email is required".to_string()));
    }

    let user_row = sqlx::query(
        "SELECT id, email, full_name
         FROM users
         WHERE email = $1 AND is_active = TRUE",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;

    let Some(user_row) = user_row else {
        return Err(ApiError::NotFound("target user not found".to_string()));
    };

    let target_user_id: Uuid = user_row.try_get("id")?;

    let inserted = sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, $3::text::organization_role)
         RETURNING joined_at",
    )
    .bind(auth.organization_id)
    .bind(target_user_id)
    .bind(req.role.as_str())
    .fetch_one(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(OrgMemberResponse {
            user_id: target_user_id,
            email: user_row.try_get("email")?,
            full_name: user_row.try_get("full_name")?,
            role: req.role,
            joined_at: inserted.try_get("joined_at")?,
        }),
    ))
}

/// `PATCH /api/v1/orgs/members/{user_id}` — actualiza el rol evitando dejar la organización sin `owner`.
pub async fn update_member_role(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(target_user_id): Path<Uuid>,
    Json(req): Json<UpdateMemberRoleRequest>,
) -> Result<Json<OrgMemberResponse>, ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let mut tx = state.db.begin().await?;

    let member_rows = sqlx::query(
        "SELECT user_id, role::text AS role
         FROM organization_members
         WHERE organization_id = $1
         FOR UPDATE",
    )
    .bind(auth.organization_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut current_role: Option<Role> = None;
    let mut owner_count = 0usize;

    for row in member_rows {
        let uid: Uuid = row.try_get("user_id")?;
        let role_str: String = row.try_get("role")?;
        let role: Role = role_str
            .parse()
            .map_err(|msg: String| ApiError::Internal(msg.into()))?;
        if role == Role::Owner {
            owner_count += 1;
        }
        if uid == target_user_id {
            current_role = Some(role);
        }
    }

    let Some(existing_role) = current_role else {
        return Err(ApiError::NotFound(
            "member not found in organization".to_string(),
        ));
    };

    if existing_role == Role::Owner && req.role != Role::Owner && owner_count <= 1 {
        return Err(ApiError::Conflict(
            "cannot demote the last owner of the organization".to_string(),
        ));
    }

    sqlx::query(
        "UPDATE organization_members
         SET role = $3::text::organization_role
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(auth.organization_id)
    .bind(target_user_id)
    .bind(req.role.as_str())
    .execute(&mut *tx)
    .await?;

    let detail_row = sqlx::query(
        "SELECT u.email, u.full_name, m.joined_at
         FROM organization_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = $1 AND m.user_id = $2",
    )
    .bind(auth.organization_id)
    .bind(target_user_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(OrgMemberResponse {
        user_id: target_user_id,
        email: detail_row.try_get("email")?,
        full_name: detail_row.try_get("full_name")?,
        role: req.role,
        joined_at: detail_row.try_get("joined_at")?,
    }))
}

/// `DELETE /api/v1/orgs/members/{user_id}` — remueve un miembro protegiendo al último `owner`.
pub async fn remove_member(
    State(state): State<AppState>,
    auth: OrgAuth,
    Path(target_user_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    auth.authorize(Role::Owner, ApiScope::OrgAdmin)?;

    let mut tx = state.db.begin().await?;

    let member_rows = sqlx::query(
        "SELECT user_id, role::text AS role
         FROM organization_members
         WHERE organization_id = $1
         FOR UPDATE",
    )
    .bind(auth.organization_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut current_role: Option<Role> = None;
    let mut owner_count = 0usize;

    for row in member_rows {
        let uid: Uuid = row.try_get("user_id")?;
        let role_str: String = row.try_get("role")?;
        let role: Role = role_str
            .parse()
            .map_err(|msg: String| ApiError::Internal(msg.into()))?;
        if role == Role::Owner {
            owner_count += 1;
        }
        if uid == target_user_id {
            current_role = Some(role);
        }
    }

    let Some(existing_role) = current_role else {
        return Err(ApiError::NotFound(
            "member not found in organization".to_string(),
        ));
    };

    if existing_role == Role::Owner && owner_count <= 1 {
        return Err(ApiError::Conflict(
            "cannot remove the last owner of the organization".to_string(),
        ));
    }

    sqlx::query(
        "DELETE FROM organization_members
         WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(auth.organization_id)
    .bind(target_user_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

fn validate_slug(raw: &str) -> Result<String, ApiError> {
    let slug = raw.trim().to_ascii_lowercase();
    let valid = !slug.is_empty()
        && slug.len() <= 120
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');

    if !valid {
        return Err(ApiError::Validation(
            "slug must contain only lowercase ASCII letters, digits, and single hyphens"
                .to_string(),
        ));
    }
    Ok(slug)
}

fn derive_slug(name: &str) -> Result<String, ApiError> {
    let mut out = String::new();
    let mut prev_hyphen = false;

    for ch in name.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_hyphen = false;
        } else if !prev_hyphen && !out.is_empty() {
            out.push('-');
            prev_hyphen = true;
        }
    }

    while out.ends_with('-') {
        out.pop();
    }

    if out.is_empty() {
        return Err(ApiError::Validation(
            "unable to derive slug from organization name; provide an explicit slug".to_string(),
        ));
    }

    Ok(out.chars().take(120).collect())
}
