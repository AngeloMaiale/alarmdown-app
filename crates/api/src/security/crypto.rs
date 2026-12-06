use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use domain::AlertChannelType;
use rand::RngCore;
use serde_json::{Map, Value};

use crate::{error::ApiError, security::ssrf::validate_target_url};

/// Prefijo para secretos cifrados con AES-256-GCM en `alert_channels.config`.
pub const ENCRYPTED_PREFIX: &str = "enc:v1:";
/// Marcador devuelto en respuestas HTTP para ocultar secretos persistidos.
pub const REDACTED_SECRET: &str = "***";

const NONCE_LEN: usize = 12;

/// Cifrador AES-256-GCM para credenciales de canales de alerta.
pub struct ChannelSecretCipher {
    cipher: Aes256Gcm,
}

impl ChannelSecretCipher {
    /// Crea un cifrador a partir de una clave de 32 bytes.
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new(key.into()),
        }
    }

    /// Cifra texto plano con un nonce aleatorio de 12 bytes devolviendo `enc:v1:<base64url>`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, ApiError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| ApiError::Internal("channel secret encryption failed".into()))?;

        let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        Ok(format!(
            "{ENCRYPTED_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(combined)
        ))
    }

    /// Descifra un secreto previamente cifrado con `encrypt`.
    pub fn decrypt(&self, encoded: &str) -> Result<String, ApiError> {
        let raw = encoded
            .strip_prefix(ENCRYPTED_PREFIX)
            .ok_or_else(|| ApiError::Internal("invalid encrypted secret prefix".into()))?;
        let combined = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| ApiError::Internal("invalid encrypted secret encoding".into()))?;

        if combined.len() <= NONCE_LEN {
            return Err(ApiError::Internal("truncated encrypted secret".into()));
        }

        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = self
            .cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| ApiError::Internal("channel secret decryption failed".into()))?;

        String::from_utf8(plaintext)
            .map_err(|_| ApiError::Internal("decrypted secret is not valid utf-8".into()))
    }
}

/// Valida la configuración del canal según su tipo y cifra los campos secretos antes de guardar.
pub fn protect_channel_config(
    channel_type: AlertChannelType,
    config: &Value,
    cipher: &ChannelSecretCipher,
    allow_private_urls: bool,
) -> Result<Value, ApiError> {
    let obj = config
        .as_object()
        .ok_or_else(|| ApiError::Validation("channel config must be a JSON object".to_string()))?;

    let mut out: Map<String, Value> = obj.clone();

    match channel_type {
        AlertChannelType::Telegram => {
            let chat_id = require_non_empty_str(obj, "chat_id")?;
            out.insert("chat_id".to_string(), Value::String(chat_id.to_string()));

            if let Some(raw_token) = obj.get("bot_token").and_then(Value::as_str) {
                let token = raw_token.trim();
                if token.is_empty() {
                    return Err(ApiError::Validation(
                        "telegram bot_token cannot be empty when provided".to_string(),
                    ));
                }
                if !token.starts_with(ENCRYPTED_PREFIX) {
                    out.insert(
                        "bot_token".to_string(),
                        Value::String(cipher.encrypt(token)?),
                    );
                }
            }
        }
        AlertChannelType::Email => {
            let to = require_non_empty_str(obj, "to")?.to_ascii_lowercase();
            let Some((local, domain)) = to.split_once('@') else {
                return Err(ApiError::Validation(
                    "email channel requires a valid 'to' email address".to_string(),
                ));
            };
            if local.is_empty() || domain.is_empty() || !domain.contains('.') {
                return Err(ApiError::Validation(
                    "email channel requires a valid 'to' email address".to_string(),
                ));
            }
            out.insert("to".to_string(), Value::String(to));
        }
        AlertChannelType::Webhook => {
            let raw_url = require_non_empty_str(obj, "url")?;
            let normalized_url = validate_target_url(raw_url, allow_private_urls)?;
            out.insert("url".to_string(), Value::String(normalized_url));

            let raw_secret = require_non_empty_str(obj, "signing_secret")?;
            if !raw_secret.starts_with(ENCRYPTED_PREFIX) {
                if raw_secret.len() < 16 {
                    return Err(ApiError::Validation(
                        "webhook signing_secret must be at least 16 characters".to_string(),
                    ));
                }
                out.insert(
                    "signing_secret".to_string(),
                    Value::String(cipher.encrypt(raw_secret)?),
                );
            }
        }
    }

    Ok(Value::Object(out))
}

/// Enmascara campos sensibles de `alert_channels.config` antes de devolverlos por API.
pub fn redact_channel_config(channel_type: AlertChannelType, config: &Value) -> Value {
    let Some(obj) = config.as_object() else {
        return config.clone();
    };
    let mut out = obj.clone();
    let secret_key = match channel_type {
        AlertChannelType::Telegram => Some("bot_token"),
        AlertChannelType::Webhook => Some("signing_secret"),
        AlertChannelType::Email => None,
    };

    if let Some(key) = secret_key
        && out.contains_key(key)
    {
        out.insert(key.to_string(), Value::String(REDACTED_SECRET.to_string()));
    }

    Value::Object(out)
}

fn require_non_empty_str<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, ApiError> {
    obj.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Validation(format!("channel config requires '{field}'")))
}
