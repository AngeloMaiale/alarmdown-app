use std::str::FromStr;

use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use chrono_tz::Tz;

/// Regla de ventana de mantenimiento (puntual o recurrente).
#[derive(Debug, Clone)]
pub struct MaintenanceRule {
    pub timezone: String,
    pub is_recurring: bool,
    pub cron_expression: Option<String>,
    pub duration_minutes: Option<i32>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
}

/// Evalúa si una ventana de mantenimiento está activa en el instante `now`.
pub fn is_window_active(rule: &MaintenanceRule, now: DateTime<Utc>) -> bool {
    if !rule.is_recurring {
        return match (rule.starts_at, rule.ends_at) {
            (Some(start), Some(end)) => start <= now && now < end,
            _ => false,
        };
    }

    let Some(expr) = rule.cron_expression.as_deref() else {
        return false;
    };
    let Some(duration_mins) = rule.duration_minutes.filter(|&d| d > 0) else {
        return false;
    };

    let tz = Tz::from_str(rule.timezone.trim()).unwrap_or(chrono_tz::UTC);
    is_cron_window_active(expr, duration_mins, tz, now)
}

/// Evalúa si un cron de 5 campos (`min hour dom month dow`) cubre el instante `now`.
pub fn is_cron_window_active(
    expr: &str,
    duration_minutes: i32,
    tz: Tz,
    now: DateTime<Utc>,
) -> bool {
    let Some(parsed) = CronSpec::parse(expr) else {
        return false;
    };

    let local_now = now.with_timezone(&tz);
    let max_lookback = duration_minutes.clamp(1, 10_080) as i64;

    for offset in 0..max_lookback {
        let candidate = local_now - Duration::minutes(offset);
        if parsed.matches(&candidate) {
            return true;
        }
    }

    false
}

struct CronSpec {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    days_of_month: Vec<u32>,
    months: Vec<u32>,
    days_of_week: Vec<u32>,
}

impl CronSpec {
    fn parse(expr: &str) -> Option<Self> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return None;
        }

        Some(Self {
            minutes: parse_field(parts[0], 0, 59, false)?,
            hours: parse_field(parts[1], 0, 23, false)?,
            days_of_month: parse_field(parts[2], 1, 31, false)?,
            months: parse_field(parts[3], 1, 12, false)?,
            days_of_week: parse_field(parts[4], 0, 7, true)?,
        })
    }

    fn matches(&self, dt: &DateTime<Tz>) -> bool {
        let dow = dt.weekday().num_days_from_sunday();
        self.minutes.contains(&dt.minute())
            && self.hours.contains(&dt.hour())
            && self.days_of_month.contains(&dt.day())
            && self.months.contains(&dt.month())
            && self.days_of_week.contains(&dow)
    }
}

fn parse_field(raw: &str, min: u32, max: u32, normalize_sunday: bool) -> Option<Vec<u32>> {
    let mut values = Vec::new();
    for segment in raw.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            return None;
        }

        let (range_part, step) = match seg.split_once('/') {
            Some((left, step_str)) => {
                let s = step_str.parse::<u32>().ok()?;
                if s == 0 {
                    return None;
                }
                (left, s)
            }
            None => (seg, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let s = a.parse::<u32>().ok()?;
            let e = b.parse::<u32>().ok()?;
            if s < min || e > max || s > e {
                return None;
            }
            (s, e)
        } else {
            let v = range_part.parse::<u32>().ok()?;
            if v < min || v > max {
                return None;
            }
            if step > 1 { (v, max) } else { (v, v) }
        };

        let mut cur = start;
        while cur <= end {
            let normalized = if normalize_sunday && cur == 7 { 0 } else { cur };
            if !values.contains(&normalized) {
                values.push(normalized);
            }
            cur += step;
        }
    }

    if values.is_empty() {
        None
    } else {
        Some(values)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn one_time_maintenance_window_bounds() {
        let start = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 12, 6, 11, 0, 0).unwrap();
        let rule = MaintenanceRule {
            timezone: "UTC".to_string(),
            is_recurring: false,
            cron_expression: None,
            duration_minutes: None,
            starts_at: Some(start),
            ends_at: Some(end),
        };

        assert!(!is_window_active(&rule, start - Duration::seconds(1)));
        assert!(is_window_active(&rule, start));
        assert!(is_window_active(&rule, start + Duration::minutes(30)));
        assert!(!is_window_active(&rule, end));
    }

    #[test]
    fn recurring_cron_window_and_timezone() {
        // Every Sunday at 02:00 UTC for 60 minutes (2026-12-06 is Sunday)
        let rule = MaintenanceRule {
            timezone: "UTC".to_string(),
            is_recurring: true,
            cron_expression: Some("0 2 * * 0".to_string()),
            duration_minutes: Some(60),
            starts_at: None,
            ends_at: None,
        };

        let at_start = Utc.with_ymd_and_hms(2026, 12, 6, 2, 0, 15).unwrap();
        let at_mid = Utc.with_ymd_and_hms(2026, 12, 6, 2, 59, 0).unwrap();
        let after = Utc.with_ymd_and_hms(2026, 12, 6, 3, 0, 0).unwrap();

        assert!(is_window_active(&rule, at_start));
        assert!(is_window_active(&rule, at_mid));
        assert!(!is_window_active(&rule, after));

        // 02:00 America/Caracas (UTC-4) == 06:00 UTC
        let caracas_rule = MaintenanceRule {
            timezone: "America/Caracas".to_string(),
            is_recurring: true,
            cron_expression: Some("0 2 * * 0".to_string()),
            duration_minutes: Some(30),
            starts_at: None,
            ends_at: None,
        };
        assert!(is_window_active(
            &caracas_rule,
            Utc.with_ymd_and_hms(2026, 12, 6, 6, 15, 0).unwrap()
        ));
        assert!(!is_window_active(
            &caracas_rule,
            Utc.with_ymd_and_hms(2026, 12, 6, 6, 30, 0).unwrap()
        ));
    }
}
