use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};

const API_KEY_PREFIX: &str = "ad_live_";

/// Genera un token opaco CSPRNG de 32 bytes codificado en base64url sin relleno.
pub fn generate_opaque_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Genera una API Key con prefijo `ad_live_`, devolviendo `(full_key, key_prefix, key_hash)`.
pub fn generate_api_key() -> (String, String, String) {
    let secret_part = generate_opaque_token();
    let full_key = format!("{API_KEY_PREFIX}{secret_part}");
    let key_prefix: String = full_key.chars().take(16).collect();
    let key_hash = sha256_hex(&full_key);
    (full_key, key_prefix, key_hash)
}

/// Calcula el digest SHA-256 hexadecimal en minúsculas.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}
