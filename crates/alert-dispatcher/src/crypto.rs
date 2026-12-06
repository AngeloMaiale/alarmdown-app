use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use domain::build_webhook_signing_input;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

const ENCRYPTED_PREFIX: &str = "enc:v1:";
const NONCE_LEN: usize = 12;

type HmacSha256 = Hmac<Sha256>;

/// Descifrador AES-256-GCM compatible con el formato `enc:v1:` de `crates/api`.
pub struct SecretDecryptor {
    cipher: Aes256Gcm,
}

impl SecretDecryptor {
    /// Construye un descifrador desde clave hexadecimal (64 chars) o base64 (32 bytes).
    pub fn from_env_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let key: [u8; 32] = if trimmed.len() == 64
            && let Ok(bytes) = hex::decode(trimmed)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
        {
            arr
        } else if let Ok(bytes) = STANDARD.decode(trimmed)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
        {
            arr
        } else {
            return Err(
                "invalid CHANNEL_ENCRYPTION_KEY: expected 64-char hex or 32-byte base64"
                    .to_string(),
            );
        };

        Ok(Self {
            cipher: Aes256Gcm::new(&key.into()),
        })
    }

    /// Descifra secretos con prefijo `enc:v1:` o devuelve el valor tal cual si no está cifrado.
    pub fn decrypt_if_needed(&self, raw: &str) -> Result<String, String> {
        let Some(encoded) = raw.strip_prefix(ENCRYPTED_PREFIX) else {
            return Ok(raw.to_string());
        };
        let combined = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "invalid encrypted secret base64".to_string())?;
        if combined.len() <= NONCE_LEN {
            return Err("truncated encrypted secret".to_string());
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_LEN);
        let plaintext = self
            .cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| "failed decrypting channel secret".to_string())?;
        String::from_utf8(plaintext).map_err(|_| "decrypted secret is not utf-8".to_string())
    }
}

/// Calcula la firma `sha256=<hex>` sobre `"{delivery_id}.{timestamp}.{raw_body}"`.
pub fn sign_webhook_payload(
    secret: &str,
    delivery_id: Uuid,
    timestamp: i64,
    raw_body: &str,
) -> Result<String, String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .map_err(|err| format!("invalid HMAC key: {err}"))?;
    let input = build_webhook_signing_input(delivery_id, timestamp, raw_body);
    mac.update(input.as_bytes());
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use aes_gcm::aead::Aead;

    use super::*;

    #[test]
    fn decrypt_matches_api_enc_v1_format() {
        let hex_key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let key_bytes = hex::decode(hex_key).unwrap();
        let key_arr: [u8; 32] = key_bytes.try_into().unwrap();
        let cipher = Aes256Gcm::new(&key_arr.into());

        let nonce = [3u8; 12];
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), b"bot-token-xyz".as_ref())
            .unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ct);
        let encoded = format!("enc:v1:{}", URL_SAFE_NO_PAD.encode(combined));

        let decryptor = SecretDecryptor::from_env_str(hex_key).unwrap();
        assert_eq!(
            decryptor.decrypt_if_needed(&encoded).unwrap(),
            "bot-token-xyz"
        );
    }

    #[test]
    fn webhook_hmac_signature_is_deterministic_sha256_hex() {
        let sig1 = sign_webhook_payload("secret-key", Uuid::nil(), 1_796_574_010, r#"{"ok":true}"#)
            .unwrap();
        let sig2 = sign_webhook_payload("secret-key", Uuid::nil(), 1_796_574_010, r#"{"ok":true}"#)
            .unwrap();
        assert!(sig1.starts_with("sha256="));
        assert_eq!(sig1.len(), 7 + 64);
        assert_eq!(sig1, sig2);
    }
}
