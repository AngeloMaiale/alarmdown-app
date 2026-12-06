use std::{
    net::SocketAddr,
    str::FromStr,
    time::{Duration, Instant},
};

use chrono::Utc;
use domain::{
    CheckJobPayload, CheckResultPayload, CheckStatus, HttpMethod,
    ssrf::{is_blocked_hostname, is_disallowed_ip},
};
use reqwest::{
    Method,
    header::{HeaderMap, HeaderName, HeaderValue},
    redirect::Policy,
};
use url::{Host, Url};

/// Ejecuta un chequeo HTTP/TLS completamente stateless con validación DNS anti-SSRF.
pub async fn execute_probe(
    job: &CheckJobPayload,
    worker_region: &str,
    allow_private: bool,
) -> CheckResultPayload {
    let checked_at = Utc::now();
    let cfg = &job.http_config;
    let exec = &job.execution;

    let fail = |status_code: Option<i16>, response_time_ms: i32, msg: String| CheckResultPayload {
        monitor_id: exec.monitor_id,
        organization_id: exec.organization_id,
        region: worker_region.to_string(),
        checked_at,
        status: CheckStatus::Down,
        status_code,
        response_time_ms,
        error_message: Some(msg),
        is_confirmation: exec.is_confirmation,
        attempt: exec.attempt,
    };

    let Ok(parsed) = Url::parse(cfg.url.trim()) else {
        return fail(None, 0, "INVALID_URL".to_string());
    };

    match parsed.scheme() {
        "http" | "https" => {}
        _ => return fail(None, 0, "UNSUPPORTED_URL_SCHEME".to_string()),
    }

    let Some(host) = parsed.host() else {
        return fail(None, 0, "INVALID_URL_HOST".to_string());
    };

    let port = parsed.port_or_known_default().unwrap_or(80);
    let mut pinned_resolve: Option<(String, SocketAddr)> = None;

    match host {
        Host::Domain(domain) => {
            if !allow_private && is_blocked_hostname(domain) {
                return fail(None, 0, "SSRF_BLOCKED_HOSTNAME".to_string());
            }

            let resolved: Vec<SocketAddr> = match tokio::net::lookup_host((domain, port)).await {
                Ok(addrs) => addrs.collect(),
                Err(_) => return fail(None, 0, "DNS_RESOLUTION_FAILED".to_string()),
            };

            if resolved.is_empty() {
                return fail(None, 0, "DNS_RESOLUTION_FAILED".to_string());
            }

            if !allow_private && resolved.iter().any(|addr| is_disallowed_ip(addr.ip())) {
                return fail(None, 0, "SSRF_BLOCKED_TARGET_IP".to_string());
            }

            pinned_resolve = Some((domain.to_string(), resolved[0]));
        }
        Host::Ipv4(ip) => {
            if !allow_private && is_disallowed_ip(ip.into()) {
                return fail(None, 0, "SSRF_BLOCKED_TARGET_IP".to_string());
            }
        }
        Host::Ipv6(ip) => {
            if !allow_private && is_disallowed_ip(ip.into()) {
                return fail(None, 0, "SSRF_BLOCKED_TARGET_IP".to_string());
            }
        }
    }

    let timeout = Duration::from_millis(cfg.timeout_ms.max(1) as u64);
    let redirect_policy = if cfg.follow_redirects {
        Policy::limited(10)
    } else {
        Policy::none()
    };

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .danger_accept_invalid_certs(!cfg.verify_ssl);

    if let Some((domain, addr)) = pinned_resolve {
        builder = builder.resolve(&domain, addr);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(err) => return fail(None, 0, format!("HTTP_CLIENT_INIT_FAILED: {err}")),
    };

    let method = match cfg.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Options => Method::OPTIONS,
    };

    let mut headers = HeaderMap::new();
    for (k, v) in &cfg.headers {
        let Ok(name) = HeaderName::from_str(k.trim()) else {
            return fail(None, 0, format!("INVALID_REQUEST_HEADER: {k}"));
        };
        let Ok(val) = HeaderValue::from_str(v) else {
            return fail(None, 0, format!("INVALID_REQUEST_HEADER_VALUE: {k}"));
        };
        headers.insert(name, val);
    }

    let mut req_builder = client.request(method, parsed).headers(headers);
    if matches!(cfg.method, HttpMethod::Post | HttpMethod::Put)
        && let Some(body) = &cfg.body
    {
        req_builder = req_builder.body(body.clone());
    }

    let started = Instant::now();
    let response = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            let elapsed_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
            let code_label = if err.is_timeout() {
                "CONNECTION_TIMEOUT".to_string()
            } else if err.is_connect() {
                "CONNECTION_FAILED".to_string()
            } else {
                format!("HTTP_REQUEST_ERROR: {err}")
            };
            return fail(None, elapsed_ms, code_label);
        }
    };

    let status_code = response.status().as_u16() as i16;
    let status_matches = cfg.expected_status_codes.contains(&(status_code as i32));

    let keyword_error = if status_matches && cfg.keyword.is_some() {
        let kw = cfg.keyword.as_deref().unwrap_or_default();
        match response.text().await {
            Ok(body_text) => {
                let found = body_text.contains(kw);
                if cfg.keyword_should_exist && !found {
                    Some("KEYWORD_NOT_FOUND".to_string())
                } else if !cfg.keyword_should_exist && found {
                    Some("FORBIDDEN_KEYWORD_FOUND".to_string())
                } else {
                    None
                }
            }
            Err(_) => Some("RESPONSE_BODY_READ_ERROR".to_string()),
        }
    } else {
        None
    };

    let elapsed_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;

    if !status_matches {
        return fail(
            Some(status_code),
            elapsed_ms,
            format!("UNEXPECTED_STATUS_CODE: {status_code}"),
        );
    }

    if let Some(err_msg) = keyword_error {
        return fail(Some(status_code), elapsed_ms, err_msg);
    }

    let status = if elapsed_ms > cfg.degraded_threshold_ms {
        CheckStatus::Degraded
    } else {
        CheckStatus::Up
    };

    CheckResultPayload {
        monitor_id: exec.monitor_id,
        organization_id: exec.organization_id,
        region: worker_region.to_string(),
        checked_at,
        status,
        status_code: Some(status_code),
        response_time_ms: elapsed_ms,
        error_message: None,
        is_confirmation: exec.is_confirmation,
        attempt: exec.attempt,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::Utc;
    use domain::{CheckExecutionMeta, MonitorHttpConfig};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use uuid::Uuid;

    use super::*;

    async fn spawn_one_shot_http(
        status_line: &'static str,
        body: &'static str,
        delay_ms: u64,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://127.0.0.1:{}/health", addr.port())
    }

    fn build_job(
        url: String,
        threshold_ms: i32,
        keyword: Option<String>,
        should_exist: bool,
    ) -> CheckJobPayload {
        CheckJobPayload {
            execution: CheckExecutionMeta {
                monitor_id: Uuid::new_v4(),
                organization_id: Uuid::new_v4(),
                target_region: "us-east-1".to_string(),
                scheduled_at: Utc::now(),
                is_confirmation: false,
                attempt: 1,
            },
            http_config: MonitorHttpConfig {
                url,
                method: HttpMethod::Get,
                headers: BTreeMap::new(),
                body: None,
                follow_redirects: true,
                expected_status_codes: vec![200],
                keyword,
                keyword_should_exist: should_exist,
                verify_ssl: true,
                timeout_ms: 5_000,
                degraded_threshold_ms: threshold_ms,
            },
        }
    }

    #[tokio::test]
    async fn probe_classifies_up_degraded_and_down() {
        let url_up = spawn_one_shot_http("200 OK", r#"{"status":"ok"}"#, 0).await;
        let res_up = execute_probe(
            &build_job(url_up, 2_000, Some("\"status\":\"ok\"".to_string()), true),
            "us-east-1",
            true,
        )
        .await;
        assert_eq!(res_up.status, CheckStatus::Up);
        assert_eq!(res_up.status_code, Some(200));
        assert!(res_up.error_message.is_none());

        let url_deg = spawn_one_shot_http("200 OK", "ok", 60).await;
        let res_deg = execute_probe(&build_job(url_deg, 15, None, true), "us-east-1", true).await;
        assert_eq!(res_deg.status, CheckStatus::Degraded);

        let url_503 = spawn_one_shot_http("503 Service Unavailable", "err", 0).await;
        let res_503 =
            execute_probe(&build_job(url_503, 2_000, None, true), "us-east-1", true).await;
        assert_eq!(res_503.status, CheckStatus::Down);
        assert_eq!(res_503.status_code, Some(503));
        assert_eq!(
            res_503.error_message.as_deref(),
            Some("UNEXPECTED_STATUS_CODE: 503")
        );

        let url_kw = spawn_one_shot_http("200 OK", "maintenance", 0).await;
        let res_kw = execute_probe(
            &build_job(url_kw, 2_000, Some("healthy".to_string()), true),
            "us-east-1",
            true,
        )
        .await;
        assert_eq!(res_kw.status, CheckStatus::Down);
        assert_eq!(res_kw.error_message.as_deref(), Some("KEYWORD_NOT_FOUND"));
    }

    #[tokio::test]
    async fn probe_blocks_private_ip_when_ssrf_enabled() {
        let job = build_job(
            "http://127.0.0.1:9999/health".to_string(),
            2_000,
            None,
            true,
        );
        let res = execute_probe(&job, "us-east-1", false).await;
        assert_eq!(res.status, CheckStatus::Down);
        assert_eq!(res.error_message.as_deref(), Some("SSRF_BLOCKED_TARGET_IP"));
    }
}
