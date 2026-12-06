use crate::enums::{AlertType, CheckStatus, MonitorStatus};

/// Instantánea del estado y umbrales configurados de un monitor en PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorSnapshot {
    pub current_status: MonitorStatus,
    pub consecutive_successes: i32,
    pub consecutive_failures: i32,
    pub confirmation_retries: i32,
    pub recovery_threshold: i32,
    pub failure_region_threshold: i32,
}

/// Datos de entrada de un resultado de chequeo recibido por `evaluator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionInput {
    pub check_status: CheckStatus,
    pub is_confirmation: bool,
    pub attempt: u32,
    pub failed_region_count: i32,
    pub in_maintenance: bool,
}

/// Decisión determinista calculada por la máquina de estados del monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionDecision {
    pub new_status: MonitorStatus,
    pub consecutive_successes: i32,
    pub consecutive_failures: i32,
    pub status_changed: bool,
    pub open_incident: bool,
    pub resolve_incident: bool,
    pub enqueue_confirmation: Option<u32>,
    pub emit_alert: Option<AlertType>,
}

/// Evalúa la transición de estado de un monitor sin efectos secundarios.
pub fn evaluate_transition(
    snapshot: MonitorSnapshot,
    input: TransitionInput,
) -> TransitionDecision {
    if snapshot.current_status == MonitorStatus::Paused {
        return TransitionDecision {
            new_status: MonitorStatus::Paused,
            consecutive_successes: snapshot.consecutive_successes,
            consecutive_failures: snapshot.consecutive_failures,
            status_changed: false,
            open_incident: false,
            resolve_incident: false,
            enqueue_confirmation: None,
            emit_alert: None,
        };
    }

    let recovery_threshold = snapshot.recovery_threshold.max(1);
    let confirmation_retries = snapshot.confirmation_retries.max(0) as u32;
    let region_threshold = snapshot.failure_region_threshold.max(1);

    if input.in_maintenance {
        return match input.check_status {
            CheckStatus::Up | CheckStatus::Degraded => {
                let next_successes = snapshot.consecutive_successes + 1;
                let should_resolve = snapshot.current_status == MonitorStatus::Down
                    && next_successes >= recovery_threshold;
                TransitionDecision {
                    new_status: MonitorStatus::Maintenance,
                    consecutive_successes: next_successes,
                    consecutive_failures: 0,
                    status_changed: snapshot.current_status != MonitorStatus::Maintenance,
                    open_incident: false,
                    resolve_incident: should_resolve,
                    enqueue_confirmation: None,
                    emit_alert: None,
                }
            }
            CheckStatus::Down => TransitionDecision {
                new_status: MonitorStatus::Maintenance,
                consecutive_successes: 0,
                consecutive_failures: snapshot.consecutive_failures + 1,
                status_changed: snapshot.current_status != MonitorStatus::Maintenance,
                open_incident: false,
                resolve_incident: false,
                enqueue_confirmation: None,
                emit_alert: None,
            },
        };
    }

    match input.check_status {
        CheckStatus::Up | CheckStatus::Degraded => {
            let healthy_status = if input.check_status == CheckStatus::Up {
                MonitorStatus::Up
            } else {
                MonitorStatus::Degraded
            };
            let healthy_alert = if input.check_status == CheckStatus::Up {
                AlertType::Up
            } else {
                AlertType::Degraded
            };

            let next_successes = snapshot.consecutive_successes + 1;

            if snapshot.current_status == MonitorStatus::Down {
                if next_successes >= recovery_threshold {
                    TransitionDecision {
                        new_status: healthy_status,
                        consecutive_successes: next_successes,
                        consecutive_failures: 0,
                        status_changed: true,
                        open_incident: false,
                        resolve_incident: true,
                        enqueue_confirmation: None,
                        emit_alert: Some(healthy_alert),
                    }
                } else {
                    TransitionDecision {
                        new_status: MonitorStatus::Down,
                        consecutive_successes: next_successes,
                        consecutive_failures: 0,
                        status_changed: false,
                        open_incident: false,
                        resolve_incident: false,
                        enqueue_confirmation: None,
                        emit_alert: None,
                    }
                }
            } else {
                let status_changed = snapshot.current_status != healthy_status;
                let emit_alert = match (snapshot.current_status, healthy_status) {
                    (prev, MonitorStatus::Degraded) if prev != MonitorStatus::Degraded => {
                        Some(AlertType::Degraded)
                    }
                    (MonitorStatus::Degraded, MonitorStatus::Up) => Some(AlertType::Up),
                    _ => None,
                };

                TransitionDecision {
                    new_status: healthy_status,
                    consecutive_successes: next_successes,
                    consecutive_failures: 0,
                    status_changed,
                    open_incident: false,
                    resolve_incident: false,
                    enqueue_confirmation: None,
                    emit_alert,
                }
            }
        }
        CheckStatus::Down => {
            let next_failures = snapshot.consecutive_failures + 1;

            if snapshot.current_status == MonitorStatus::Down {
                return TransitionDecision {
                    new_status: MonitorStatus::Down,
                    consecutive_successes: 0,
                    consecutive_failures: next_failures,
                    status_changed: false,
                    open_incident: false,
                    resolve_incident: false,
                    enqueue_confirmation: None,
                    emit_alert: None,
                };
            }

            let retries_completed = if confirmation_retries == 0 {
                true
            } else {
                input.is_confirmation && input.attempt.saturating_sub(1) >= confirmation_retries
            };
            let regions_met = input.failed_region_count >= region_threshold;

            if retries_completed && regions_met {
                TransitionDecision {
                    new_status: MonitorStatus::Down,
                    consecutive_successes: 0,
                    consecutive_failures: next_failures,
                    status_changed: true,
                    open_incident: true,
                    resolve_incident: false,
                    enqueue_confirmation: None,
                    emit_alert: Some(AlertType::Down),
                }
            } else {
                let next_attempt = if !retries_completed && input.attempt <= confirmation_retries {
                    Some(input.attempt + 1)
                } else {
                    None
                };
                TransitionDecision {
                    new_status: MonitorStatus::Unconfirmed,
                    consecutive_successes: 0,
                    consecutive_failures: next_failures,
                    status_changed: snapshot.current_status != MonitorStatus::Unconfirmed,
                    open_incident: false,
                    resolve_incident: false,
                    enqueue_confirmation: next_attempt,
                    emit_alert: None,
                }
            }
        }
    }
}
