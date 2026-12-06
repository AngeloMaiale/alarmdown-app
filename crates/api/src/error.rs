use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;
use thiserror::Error;

/// Media type oficial de RFC 9457 (Problem Details for HTTP APIs).
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Cuerpo de error estandarizado compatible con RFC 9457.
#[derive(Debug, Serialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub r#type: String,
    pub title: &'static str,
    pub status: u16,
    pub detail: String,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

/// Errores de aplicación mapeados automáticamente a respuestas RFC 9457.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Validation(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("refresh token reuse detected; token family revoked")]
    TokenReuseDetected,

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("internal server error")]
    Internal(#[source] anyhow_like::BoxError),
}

mod anyhow_like {
    pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
}

impl ApiError {
    /// Construye un error interno registrable sin exponer detalles al cliente.
    pub fn internal<E>(err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Internal(Box::new(err))
    }

    fn problem_parts(&self) -> (StatusCode, &'static str, &'static str, &'static str, String) {
        match self {
            Self::BadRequest(detail) => (
                StatusCode::BAD_REQUEST,
                "https://alarmdown.dev/errors/bad-request",
                "Bad Request",
                "BAD_REQUEST",
                detail.clone(),
            ),
            Self::Validation(detail) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "https://alarmdown.dev/errors/validation-error",
                "Unprocessable Entity",
                "VALIDATION_ERROR",
                detail.clone(),
            ),
            Self::Unauthorized(detail) => (
                StatusCode::UNAUTHORIZED,
                "https://alarmdown.dev/errors/unauthorized",
                "Unauthorized",
                "UNAUTHORIZED",
                detail.clone(),
            ),
            Self::TokenReuseDetected => (
                StatusCode::UNAUTHORIZED,
                "https://alarmdown.dev/errors/token-reuse-detected",
                "Unauthorized",
                "TOKEN_REUSE_DETECTED",
                "refresh token reuse detected; session family revoked".to_string(),
            ),
            Self::Forbidden(detail) => (
                StatusCode::FORBIDDEN,
                "https://alarmdown.dev/errors/forbidden",
                "Forbidden",
                "FORBIDDEN",
                detail.clone(),
            ),
            Self::NotFound(detail) => (
                StatusCode::NOT_FOUND,
                "https://alarmdown.dev/errors/not-found",
                "Not Found",
                "NOT_FOUND",
                detail.clone(),
            ),
            Self::Conflict(detail) => (
                StatusCode::CONFLICT,
                "https://alarmdown.dev/errors/conflict",
                "Conflict",
                "CONFLICT",
                detail.clone(),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://alarmdown.dev/errors/internal-error",
                "Internal Server Error",
                "INTERNAL_ERROR",
                "an unexpected internal error occurred".to_string(),
            ),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db_err) = &err {
            match db_err.code().as_deref() {
                Some("23505") => {
                    return Self::Conflict("resource already exists".to_string());
                }
                Some("23503") | Some("23514") => {
                    return Self::Validation("request violates database constraints".to_string());
                }
                _ => {}
            }
        }
        Self::Internal(Box::new(err))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(ref err) = self {
            tracing::error!(error = %err, "internal api error");
        }

        let (status, r#type, title, code, detail) = self.problem_parts();
        let body = ProblemDetails {
            r#type: r#type.to_string(),
            title,
            status: status.as_u16(),
            detail,
            code,
            instance: None,
        };

        let mut response = (status, Json(body)).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
        );
        response
    }
}
