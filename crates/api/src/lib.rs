pub mod alerts;
pub mod app;
pub mod auth;
pub mod config;
pub mod error;
pub mod pagination;
pub mod routes;
pub mod security;
pub mod state;

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use axum::{
        body::{Body, to_bytes},
        response::IntoResponse,
    };
    use chrono::{TimeZone, Utc};
    use domain::AlertChannelType;
    use http::{Request, StatusCode, header};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::{
        alerts::LoggingAlertEventPublisher,
        app::{REQUEST_ID_HEADER, build_router},
        config::{ApiConfig, ConfigError},
        error::{ApiError, PROBLEM_JSON_CONTENT_TYPE},
        pagination::{CheckCursor, resolve_page_limit},
        security::{
            crypto::{
                ChannelSecretCipher, ENCRYPTED_PREFIX, REDACTED_SECRET, protect_channel_config,
                redact_channel_config,
            },
            jwt::JwtService,
            password::{hash_password, verify_password},
            ssrf::validate_target_url,
            tokens::{generate_api_key, generate_opaque_token, sha256_hex},
        },
        state::AppState,
    };

    fn test_jwt_service(ttl_secs: i64) -> Arc<JwtService> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8 keypair");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
        Arc::new(JwtService::from_ed_der(
            pkcs8.as_ref(),
            kp.public_key().as_ref(),
            ttl_secs,
        ))
    }

    fn test_state() -> AppState {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://alarmdown:alarmdown_dev@localhost:5432/alarmdown")
            .expect("valid lazy postgres URL");
        let redis = redis::Client::open("redis://127.0.0.1:6379/").expect("valid redis URL");
        let cipher = Arc::new(ChannelSecretCipher::new(&[7u8; 32]));
        let publisher = Arc::new(LoggingAlertEventPublisher);
        AppState::new(
            db,
            redis,
            test_jwt_service(900),
            604_800,
            false,
            cipher,
            publisher,
        )
    }

    #[tokio::test]
    async fn healthz_returns_ok_and_generates_request_id() {
        let app = build_router(test_state());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router response");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(REQUEST_ID_HEADER));

        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let json: Value = serde_json::from_slice(&bytes).expect("valid json");
        assert_eq!(json["status"], "ok");
        assert_eq!(json["service"], "alarmdown-api");
    }

    #[tokio::test]
    async fn healthz_propagates_existing_request_id() {
        let app = build_router(test_state());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header(REQUEST_ID_HEADER, "req-trace-001")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router response");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(REQUEST_ID_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("req-trace-001")
        );
    }

    #[tokio::test]
    async fn unauthenticated_protected_endpoints_return_rfc9457_401() {
        for uri in [
            "/api/v1/auth/me",
            "/api/v1/orgs/members",
            "/api/v1/monitors",
            "/api/v1/maintenance-windows",
            "/api/v1/alert-channels",
        ] {
            let app = build_router(test_state());
            let response = app
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .expect("router response");

            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some(PROBLEM_JSON_CONTENT_TYPE)
            );

            let bytes = to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body bytes");
            let json: Value = serde_json::from_slice(&bytes).expect("valid problem json");
            assert_eq!(json["status"], 401);
            assert_eq!(json["code"], "UNAUTHORIZED");
            assert!(json.get("type").is_some());
            assert!(json.get("title").is_some());
            assert!(json.get("detail").is_some());
        }
    }

    #[tokio::test]
    async fn argon2_password_hash_and_verify() {
        let hash = hash_password("sup3r-s3cur3-pass".to_string())
            .await
            .expect("hash password");
        assert!(hash.starts_with("$argon2"));

        assert!(
            verify_password("sup3r-s3cur3-pass".to_string(), hash.clone())
                .await
                .expect("verify valid")
        );
        assert!(
            !verify_password("wrong-password".to_string(), hash)
                .await
                .expect("verify invalid")
        );
    }

    #[test]
    fn eddsa_jwt_issue_and_verify() {
        let jwt = test_jwt_service(900);
        let user_id = Uuid::new_v4();
        let token = jwt
            .issue_access_token(user_id, "angel@alarmdown.dev")
            .expect("issue token");

        let claims = jwt.verify_access_token(&token).expect("verify token");
        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.email, "angel@alarmdown.dev");

        let other_jwt = test_jwt_service(900);
        assert!(other_jwt.verify_access_token(&token).is_err());

        let expired_jwt = test_jwt_service(-60);
        let expired_token = expired_jwt
            .issue_access_token(user_id, "angel@alarmdown.dev")
            .expect("issue expired token");
        assert!(expired_jwt.verify_access_token(&expired_token).is_err());
    }

    #[test]
    fn opaque_token_api_key_and_sha256_determinism() {
        let t1 = generate_opaque_token();
        let t2 = generate_opaque_token();
        assert_ne!(t1, t2);
        assert!(t1.len() >= 40);

        let (full_key, prefix, hash) = generate_api_key();
        assert!(full_key.starts_with("ad_live_"));
        assert_eq!(prefix.len(), 16);
        assert!(full_key.starts_with(&prefix));
        assert_eq!(hash, sha256_hex(&full_key));
        assert_eq!(hash.len(), 64);
    }

    #[tokio::test]
    async fn rfc9457_api_error_response_shape() {
        let response = ApiError::TokenReuseDetected.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(PROBLEM_JSON_CONTENT_TYPE)
        );

        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let json: Value = serde_json::from_slice(&bytes).expect("problem json");
        assert_eq!(json["code"], "TOKEN_REUSE_DETECTED");
        assert_eq!(json["status"], 401);
        assert_eq!(json["title"], "Unauthorized");
        assert_eq!(
            json["type"],
            "https://alarmdown.dev/errors/token-reuse-detected"
        );
    }

    #[test]
    fn composite_cursor_and_page_limit_bounds() {
        let cursor = CheckCursor {
            checked_at: Utc.with_ymd_and_hms(2026, 12, 6, 16, 40, 0).unwrap(),
            id: 42_001,
        };
        let encoded = cursor.encode().expect("encode cursor");
        let decoded = CheckCursor::decode(&encoded).expect("decode cursor");
        assert_eq!(decoded, cursor);
        assert!(CheckCursor::decode("not-valid-base64!!!").is_err());

        assert_eq!(resolve_page_limit(None).expect("default limit"), 50);
        assert_eq!(resolve_page_limit(Some(25)).expect("explicit limit"), 25);
        assert_eq!(resolve_page_limit(Some(500)).expect("clamped limit"), 200);
        assert!(resolve_page_limit(Some(0)).is_err());
    }

    #[test]
    fn ssrf_validator_blocks_private_and_imds_by_default() {
        for blocked in [
            "http://127.0.0.1:8080/health",
            "http://localhost:3000",
            "https://10.0.0.1/internal",
            "http://192.168.1.50/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/status",
            "http://[::1]:8080/",
            "http://[::ffff:169.254.169.254]/latest",
            "https://service.internal/metrics",
            "ftp://example.com/file",
            "https://user:pass@example.com/health",
        ] {
            assert!(
                validate_target_url(blocked, false).is_err(),
                "expected SSRF validator to block {blocked}"
            );
        }

        assert!(validate_target_url("https://api.example.com/health", false).is_ok());
        assert!(validate_target_url("http://127.0.0.1:8080/health", true).is_ok());
        assert!(validate_target_url("http://localhost:3000/health", true).is_ok());
    }

    #[test]
    fn aes_gcm_channel_secret_encryption_and_redaction() {
        let cipher = ChannelSecretCipher::new(&[9u8; 32]);
        let wrong_cipher = ChannelSecretCipher::new(&[1u8; 32]);

        let e1 = cipher.encrypt("super-secret-value").expect("encrypt 1");
        let e2 = cipher.encrypt("super-secret-value").expect("encrypt 2");
        assert!(e1.starts_with(ENCRYPTED_PREFIX));
        assert_ne!(e1, e2);
        assert_eq!(cipher.decrypt(&e1).expect("decrypt"), "super-secret-value");
        assert!(wrong_cipher.decrypt(&e1).is_err());

        let protected_tg = protect_channel_config(
            AlertChannelType::Telegram,
            &json!({ "chat_id": "-100123456", "bot_token": "123456:ABC-DEF" }),
            &cipher,
            false,
        )
        .expect("protect telegram");
        let stored_token = protected_tg["bot_token"].as_str().expect("stored token");
        assert!(stored_token.starts_with(ENCRYPTED_PREFIX));
        assert_eq!(
            cipher.decrypt(stored_token).expect("decrypt token"),
            "123456:ABC-DEF"
        );

        let redacted_tg = redact_channel_config(AlertChannelType::Telegram, &protected_tg);
        assert_eq!(redacted_tg["bot_token"], REDACTED_SECRET);
        assert_eq!(redacted_tg["chat_id"], "-100123456");

        let protected_wh = protect_channel_config(
            AlertChannelType::Webhook,
            &json!({ "url": "https://hooks.example.com/alarmdown", "signing_secret": "webhook-secret-123456" }),
            &cipher,
            false,
        )
        .expect("protect webhook");
        assert!(
            protected_wh["signing_secret"]
                .as_str()
                .unwrap()
                .starts_with(ENCRYPTED_PREFIX)
        );
        let redacted_wh = redact_channel_config(AlertChannelType::Webhook, &protected_wh);
        assert_eq!(redacted_wh["signing_secret"], REDACTED_SECRET);
    }

    #[test]
    fn config_requires_database_redis_jwt_and_encryption_key() {
        let empty = HashMap::<&str, &str>::new();
        let err = ApiConfig::from_lookup(|k| empty.get(k).map(|v| (*v).to_string()))
            .expect_err("missing DATABASE_URL should fail");
        assert!(matches!(err, ConfigError::MissingVar("DATABASE_URL")));

        let mut env = HashMap::new();
        env.insert("DATABASE_URL", "postgres://localhost/alarmdown");
        env.insert("REDIS_URL", "redis://localhost:6379");
        env.insert("JWT_PRIVATE_KEY_PEM", "priv");
        env.insert("JWT_PUBLIC_KEY_PEM", "pub");
        env.insert(
            "CHANNEL_ENCRYPTION_KEY",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        env.insert("ALLOW_PRIVATE_MONITOR_TARGETS", "true");

        let cfg =
            ApiConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string())).expect("valid config");
        assert_eq!(cfg.socket_addr(), "0.0.0.0:8080");
        assert_eq!(cfg.access_token_ttl_secs, 900);
        assert_eq!(cfg.refresh_token_ttl_secs, 604_800);
        assert!(cfg.allow_private_monitor_targets);
        assert!(!cfg.json_logs);
    }
}
