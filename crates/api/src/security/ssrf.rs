use std::net::IpAddr;

use domain::ssrf::{is_blocked_hostname, is_disallowed_ip, is_disallowed_ipv4};
use url::{Host, Url};

use crate::error::ApiError;

/// Valida una URL objetivo de monitor o webhook aplicando defensa SSRF por defecto.
pub fn validate_target_url(raw_url: &str, allow_private: bool) -> Result<String, ApiError> {
    let trimmed = raw_url.trim();
    let parsed =
        Url::parse(trimmed).map_err(|_| ApiError::Validation("invalid target URL".to_string()))?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(ApiError::Validation(
                "target URL must use http or https scheme".to_string(),
            ));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::Validation(
            "target URL must not contain embedded credentials".to_string(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(ApiError::Validation(
            "target URL must include a valid host".to_string(),
        ));
    };

    if !allow_private {
        match host {
            Host::Domain(domain) => {
                if is_blocked_hostname(domain) {
                    return Err(ApiError::Validation(
                        "target URL hostname is not allowed".to_string(),
                    ));
                }
            }
            Host::Ipv4(ip) => {
                if is_disallowed_ipv4(ip) {
                    return Err(ApiError::Validation(
                        "target URL IP address is not allowed".to_string(),
                    ));
                }
            }
            Host::Ipv6(ip) => {
                if is_disallowed_ip(IpAddr::V6(ip)) {
                    return Err(ApiError::Validation(
                        "target URL IP address is not allowed".to_string(),
                    ));
                }
            }
        }
    }

    Ok(parsed.to_string())
}
