use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Límite de resultados por página por defecto.
pub const DEFAULT_PAGE_LIMIT: i64 = 50;

/// Límite máximo permitido por página.
pub const MAX_PAGE_LIMIT: i64 = 200;

/// Resuelve el tamaño de página validando `>= 1` y acotando a `MAX_PAGE_LIMIT`.
pub fn resolve_page_limit(requested: Option<i64>) -> Result<i64, ApiError> {
    match requested {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(limit) if limit < 1 => {
            Err(ApiError::Validation("limit must be at least 1".to_string()))
        }
        Some(limit) => Ok(limit.min(MAX_PAGE_LIMIT)),
    }
}

/// Cursor compuesto `(checked_at, id)` para paginación eficiente sobre `check_results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckCursor {
    pub checked_at: DateTime<Utc>,
    pub id: i64,
}

impl CheckCursor {
    /// Codifica el cursor en base64url sin relleno.
    pub fn encode(&self) -> Result<String, ApiError> {
        let json = serde_json::to_vec(self).map_err(ApiError::internal)?;
        Ok(URL_SAFE_NO_PAD.encode(json))
    }

    /// Decodifica y valida un cursor compuesto recibido por query param.
    pub fn decode(raw: &str) -> Result<Self, ApiError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(raw.trim())
            .map_err(|_| ApiError::BadRequest("invalid pagination cursor".to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::BadRequest("invalid pagination cursor".to_string()))
    }
}

/// Respuesta paginada por cursor compuesto.
#[derive(Debug, Clone, Serialize)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}
