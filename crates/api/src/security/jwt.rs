use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;

/// Claims emitidos dentro del Access Token JWT firmado con EdDSA (Ed25519).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub email: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
}

/// Servicio para emitir y validar Access Tokens JWT mediante EdDSA (Ed25519).
pub struct JwtService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    access_ttl_secs: i64,
}

impl JwtService {
    /// Inicializa el servicio a partir de claves Ed25519 en formato PEM (acepta `\n` escapados).
    pub fn from_ed_pem(
        private_pem: &str,
        public_pem: &str,
        access_ttl_secs: i64,
    ) -> Result<Self, jsonwebtoken::errors::Error> {
        let priv_normalized = private_pem.replace("\\n", "\n");
        let pub_normalized = public_pem.replace("\\n", "\n");

        let encoding_key = EncodingKey::from_ed_pem(priv_normalized.as_bytes())?;
        let decoding_key = DecodingKey::from_ed_pem(pub_normalized.as_bytes())?;

        Ok(Self {
            encoding_key,
            decoding_key,
            access_ttl_secs,
        })
    }

    /// Inicializa el servicio a partir de claves Ed25519 en formato DER.
    pub fn from_ed_der(pkcs8_der: &[u8], pub_der: &[u8], access_ttl_secs: i64) -> Self {
        Self {
            encoding_key: EncodingKey::from_ed_der(pkcs8_der),
            decoding_key: DecodingKey::from_ed_der(pub_der),
            access_ttl_secs,
        }
    }

    /// Devuelve el TTL configurado para Access Tokens en segundos.
    pub fn access_ttl_secs(&self) -> i64 {
        self.access_ttl_secs
    }

    /// Emite un Access Token JWT firmado con `Algorithm::EdDSA`.
    pub fn issue_access_token(&self, user_id: Uuid, email: &str) -> Result<String, ApiError> {
        let now = Utc::now().timestamp();
        let claims = Claims {
            sub: user_id,
            email: email.to_string(),
            iat: now,
            exp: now + self.access_ttl_secs,
            jti: Uuid::new_v4(),
        };

        encode(&Header::new(Algorithm::EdDSA), &claims, &self.encoding_key)
            .map_err(ApiError::internal)
    }

    /// Valida un Access Token JWT exigiendo explícitamente `Algorithm::EdDSA`.
    pub fn verify_access_token(&self, token: &str) -> Result<Claims, ApiError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = true;
        validation.leeway = 5;

        decode::<Claims>(token, &self.decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(|_| ApiError::Unauthorized("invalid or expired access token".to_string()))
    }
}
