pub mod enums;
pub mod events;
pub mod ssrf;
pub mod state_machine;
pub mod webhook;

pub use enums::{
    AlertChannelType, AlertType, ApiScope, CheckStatus, HttpMethod, MonitorStatus, Role,
};
pub use events::{
    AlertEventPayload, CURRENT_SCHEMA_VERSION, CheckExecutionMeta, CheckJobPayload,
    CheckResultPayload, EventEnvelope, MonitorHttpConfig,
};
pub use state_machine::{
    MonitorSnapshot, TransitionDecision, TransitionInput, evaluate_transition,
};
pub use webhook::{
    HEADER_DELIVERY_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP, WebhookPayload,
    build_webhook_signing_input,
};

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::*;

    fn base_snapshot(status: MonitorStatus) -> MonitorSnapshot {
        MonitorSnapshot {
            current_status: status,
            consecutive_successes: 0,
            consecutive_failures: 0,
            confirmation_retries: 1,
            recovery_threshold: 2,
            failure_region_threshold: 1,
        }
    }

    #[test]
    fn check_job_envelope_round_trip_and_two_blocks() {
        let mut headers = BTreeMap::new();
        headers.insert("User-Agent".to_string(), "Alarmdown/1.0".to_string());

        let payload = CheckJobPayload {
            execution: CheckExecutionMeta {
                monitor_id: Uuid::new_v4(),
                organization_id: Uuid::new_v4(),
                target_region: "us-east-1".to_string(),
                scheduled_at: Utc.with_ymd_and_hms(2026, 12, 6, 16, 20, 0).unwrap(),
                is_confirmation: true,
                attempt: 2,
            },
            http_config: MonitorHttpConfig {
                url: "https://api.example.com/health".to_string(),
                method: HttpMethod::Get,
                headers,
                body: None,
                follow_redirects: true,
                expected_status_codes: vec![200, 204],
                keyword: Some("\"status\":\"ok\"".to_string()),
                keyword_should_exist: true,
                verify_ssl: true,
                timeout_ms: 10_000,
                degraded_threshold_ms: 2_000,
            },
        };

        let envelope = EventEnvelope::new("trace-123", payload);
        let value = serde_json::to_value(&envelope).expect("serialize check_job envelope");

        assert_eq!(value["schema_version"], CURRENT_SCHEMA_VERSION);
        assert!(value["payload"].get("execution").is_some());
        assert!(value["payload"].get("http_config").is_some());

        let decoded: EventEnvelope<CheckJobPayload> =
            serde_json::from_value(value).expect("deserialize check_job envelope");
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn check_result_and_alert_event_round_trip() {
        let check_result = EventEnvelope::new(
            "trace-456",
            CheckResultPayload {
                monitor_id: Uuid::new_v4(),
                organization_id: Uuid::new_v4(),
                region: "eu-west-1".to_string(),
                checked_at: Utc.with_ymd_and_hms(2026, 12, 6, 16, 20, 5).unwrap(),
                status: CheckStatus::Degraded,
                status_code: Some(200),
                response_time_ms: 2450,
                error_message: None,
                is_confirmation: false,
                attempt: 1,
            },
        );

        let cr_json = serde_json::to_string(&check_result).expect("serialize check_result");
        let cr_decoded: EventEnvelope<CheckResultPayload> =
            serde_json::from_str(&cr_json).expect("deserialize check_result");
        assert_eq!(cr_decoded, check_result);

        let alert_event = EventEnvelope::new(
            "trace-789",
            AlertEventPayload {
                organization_id: Uuid::new_v4(),
                monitor_id: Uuid::new_v4(),
                monitor_name: "API de Pagos".to_string(),
                incident_id: Some(Uuid::new_v4()),
                alert_type: AlertType::Down,
                previous_status: MonitorStatus::Unconfirmed,
                new_status: MonitorStatus::Down,
                cause: "HTTP 502 Bad Gateway".to_string(),
                occurred_at: Utc.with_ymd_and_hms(2026, 12, 6, 16, 20, 10).unwrap(),
            },
        );

        let ae_json = serde_json::to_string(&alert_event).expect("serialize alert_event");
        let ae_decoded: EventEnvelope<AlertEventPayload> =
            serde_json::from_str(&ae_json).expect("deserialize alert_event");
        assert_eq!(ae_decoded, alert_event);
    }

    #[test]
    fn api_scope_serializes_as_resource_action() {
        assert_eq!(
            serde_json::to_value(ApiScope::MonitorsRead).unwrap(),
            serde_json::json!("monitors:read")
        );
        assert_eq!(
            serde_json::to_value(ApiScope::MaintenanceWrite).unwrap(),
            serde_json::json!("maintenance:write")
        );
        assert_eq!(
            serde_json::to_value(ApiScope::OrgAdmin).unwrap(),
            serde_json::json!("org:admin")
        );
    }

    #[test]
    fn webhook_signing_input_format() {
        let delivery_id = Uuid::nil();
        let input = build_webhook_signing_input(delivery_id, 1_796_574_010, r#"{"event":"DOWN"}"#);
        assert_eq!(
            input,
            r#"00000000-0000-0000-0000-000000000000.1796574010.{"event":"DOWN"}"#
        );
    }

    #[test]
    fn role_hierarchy_and_from_str_round_trip() {
        assert!(Role::Owner.satisfies(Role::Owner));
        assert!(Role::Owner.satisfies(Role::Worker));
        assert!(Role::Owner.satisfies(Role::Viewer));
        assert!(Role::Worker.satisfies(Role::Worker));
        assert!(Role::Worker.satisfies(Role::Viewer));
        assert!(!Role::Worker.satisfies(Role::Owner));
        assert!(Role::Viewer.satisfies(Role::Viewer));
        assert!(!Role::Viewer.satisfies(Role::Worker));

        for role in [Role::Owner, Role::Worker, Role::Viewer] {
            let parsed: Role = role.as_str().parse().expect("valid role");
            assert_eq!(parsed, role);
            assert_eq!(role.to_string(), role.as_str());
        }
        assert!("superadmin".parse::<Role>().is_err());

        for scope in [
            ApiScope::MonitorsRead,
            ApiScope::MonitorsWrite,
            ApiScope::ChecksRead,
            ApiScope::IncidentsRead,
            ApiScope::MaintenanceRead,
            ApiScope::MaintenanceWrite,
            ApiScope::AlertsRead,
            ApiScope::AlertsWrite,
            ApiScope::OrgAdmin,
        ] {
            let parsed: ApiScope = scope.as_str().parse().expect("valid scope");
            assert_eq!(parsed, scope);
            assert_eq!(scope.to_string(), scope.as_str());
        }
        assert!("monitors:delete".parse::<ApiScope>().is_err());
    }

    #[test]
    fn state_machine_pending_to_up_without_alert() {
        let d = evaluate_transition(
            base_snapshot(MonitorStatus::Pending),
            TransitionInput {
                check_status: CheckStatus::Up,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(d.new_status, MonitorStatus::Up);
        assert_eq!(d.consecutive_successes, 1);
        assert!(d.status_changed);
        assert_eq!(d.emit_alert, None);
    }

    #[test]
    fn state_machine_up_to_unconfirmed_to_down_and_false_positive_recovery() {
        let step1 = evaluate_transition(
            base_snapshot(MonitorStatus::Up),
            TransitionInput {
                check_status: CheckStatus::Down,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 1,
                in_maintenance: false,
            },
        );
        assert_eq!(step1.new_status, MonitorStatus::Unconfirmed);
        assert_eq!(step1.enqueue_confirmation, Some(2));
        assert!(!step1.open_incident);
        assert_eq!(step1.emit_alert, None);

        let mut after_step1 = base_snapshot(step1.new_status);
        after_step1.consecutive_failures = step1.consecutive_failures;

        let step2_down = evaluate_transition(
            after_step1,
            TransitionInput {
                check_status: CheckStatus::Down,
                is_confirmation: true,
                attempt: 2,
                failed_region_count: 1,
                in_maintenance: false,
            },
        );
        assert_eq!(step2_down.new_status, MonitorStatus::Down);
        assert!(step2_down.open_incident);
        assert_eq!(step2_down.enqueue_confirmation, None);
        assert_eq!(step2_down.emit_alert, Some(AlertType::Down));

        let step2_recovered = evaluate_transition(
            after_step1,
            TransitionInput {
                check_status: CheckStatus::Up,
                is_confirmation: true,
                attempt: 2,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(step2_recovered.new_status, MonitorStatus::Up);
        assert!(!step2_recovered.open_incident);
        assert_eq!(step2_recovered.emit_alert, None);
    }

    #[test]
    fn state_machine_respects_multi_region_threshold() {
        let mut snap = base_snapshot(MonitorStatus::Up);
        snap.failure_region_threshold = 2;

        let one_region = evaluate_transition(
            snap,
            TransitionInput {
                check_status: CheckStatus::Down,
                is_confirmation: true,
                attempt: 2,
                failed_region_count: 1,
                in_maintenance: false,
            },
        );
        assert_eq!(one_region.new_status, MonitorStatus::Unconfirmed);
        assert!(!one_region.open_incident);
        assert_eq!(one_region.emit_alert, None);

        let two_regions = evaluate_transition(
            snap,
            TransitionInput {
                check_status: CheckStatus::Down,
                is_confirmation: true,
                attempt: 2,
                failed_region_count: 2,
                in_maintenance: false,
            },
        );
        assert_eq!(two_regions.new_status, MonitorStatus::Down);
        assert!(two_regions.open_incident);
        assert_eq!(two_regions.emit_alert, Some(AlertType::Down));
    }

    #[test]
    fn state_machine_down_recovery_hysteresis() {
        let snap = base_snapshot(MonitorStatus::Down);

        let s1 = evaluate_transition(
            snap,
            TransitionInput {
                check_status: CheckStatus::Up,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(s1.new_status, MonitorStatus::Down);
        assert_eq!(s1.consecutive_successes, 1);
        assert!(!s1.resolve_incident);
        assert_eq!(s1.emit_alert, None);

        let mut snap2 = snap;
        snap2.consecutive_successes = s1.consecutive_successes;
        let s2 = evaluate_transition(
            snap2,
            TransitionInput {
                check_status: CheckStatus::Up,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(s2.new_status, MonitorStatus::Up);
        assert_eq!(s2.consecutive_successes, 2);
        assert!(s2.resolve_incident);
        assert_eq!(s2.emit_alert, Some(AlertType::Up));
    }

    #[test]
    fn state_machine_degraded_and_maintenance_suppression() {
        let degraded = evaluate_transition(
            base_snapshot(MonitorStatus::Up),
            TransitionInput {
                check_status: CheckStatus::Degraded,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(degraded.new_status, MonitorStatus::Degraded);
        assert_eq!(degraded.emit_alert, Some(AlertType::Degraded));

        let recovered = evaluate_transition(
            base_snapshot(MonitorStatus::Degraded),
            TransitionInput {
                check_status: CheckStatus::Up,
                is_confirmation: false,
                attempt: 1,
                failed_region_count: 0,
                in_maintenance: false,
            },
        );
        assert_eq!(recovered.new_status, MonitorStatus::Up);
        assert_eq!(recovered.emit_alert, Some(AlertType::Up));

        let maint = evaluate_transition(
            base_snapshot(MonitorStatus::Up),
            TransitionInput {
                check_status: CheckStatus::Down,
                is_confirmation: true,
                attempt: 2,
                failed_region_count: 1,
                in_maintenance: true,
            },
        );
        assert_eq!(maint.new_status, MonitorStatus::Maintenance);
        assert!(!maint.open_incident);
        assert_eq!(maint.emit_alert, None);
    }

    #[test]
    fn domain_ssrf_checks() {
        assert!(ssrf::is_blocked_hostname("localhost"));
        assert!(ssrf::is_blocked_hostname("db.internal"));
        assert!(!ssrf::is_blocked_hostname("api.example.com"));
        assert!(ssrf::is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(ssrf::is_disallowed_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!ssrf::is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
    }
}
