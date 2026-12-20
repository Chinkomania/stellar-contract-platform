//! Process-local aggregate counters and Prometheus text exposition.
//!
//! The counters are deliberately aggregate and secret-free: they record
//! request volume and outcomes only, never endpoints, keys, or payloads. The
//! exposition is deterministic for a given snapshot so it can be asserted in
//! structural tests.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use observatory_platform::{AuthFailureReason, RateLimitReason, SecurityEventCounters};
use serde::Serialize;

/// The Prometheus text exposition content type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// A point-in-time view of the API counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    /// Every HTTP request handled, including the metrics scrape itself.
    pub requests_total: u64,
    /// Successful contract-analysis requests.
    pub analyses_total: u64,
    /// Responses with a `4xx` or `5xx` status (including rate limiting).
    pub errors_total: u64,
    /// Requests rejected by the rate limiter.
    pub rate_limited_total: u64,
}

/// Extended metrics returned by the API endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetricsDetail {
    #[serde(flatten)]
    /// Aggregate counters retained for compatibility with [`MetricsSnapshot`].
    pub snapshot: MetricsSnapshot,
    /// Request outcomes grouped by normalized route and HTTP status.
    pub requests_by_route_status: BTreeMap<String, u64>,
    /// Requests rejected because authentication was missing or invalid.
    pub auth_failures_total: u64,
    /// Authentication failures keyed by fixed, secret-free reason label.
    pub auth_failures_by_reason: BTreeMap<String, u64>,
    /// Rate-limit rejections keyed by fixed reason label.
    pub rate_limited_by_reason: BTreeMap<String, u64>,
}

impl MetricsDetail {
    /// Render the snapshot in the Prometheus text exposition format.
    ///
    /// Output is stable: the same snapshot always produces the same bytes.
    #[must_use]
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        write_counter(
            &mut out,
            "observatory_api_requests_total",
            "Total HTTP requests handled.",
            self.snapshot.requests_total,
        );
        write_counter(
            &mut out,
            "observatory_api_analyses_total",
            "Successful contract-analysis requests.",
            self.snapshot.analyses_total,
        );
        write_counter(
            &mut out,
            "observatory_api_errors_total",
            "Responses with a 4xx or 5xx status.",
            self.snapshot.errors_total,
        );
        write_counter(
            &mut out,
            "observatory_api_rate_limited_total",
            "Requests rejected by the rate limiter.",
            self.snapshot.rate_limited_total,
        );
        write_counter(
            &mut out,
            "observatory_api_auth_failures_total",
            "Requests rejected because authentication was missing or invalid.",
            self.auth_failures_total,
        );
        for (route_status, value) in &self.requests_by_route_status {
            let (route, status) = route_status
                .rsplit_once(' ')
                .expect("route/status keys are always formatted by record_outcome");
            writeln!(
                out,
                "observatory_api_requests_total{{route=\"{route}\",status=\"{status}\"}} {value}"
            )
            .expect("writing to a String cannot fail");
        }
        write_labeled_counter(
            &mut out,
            "observatory_api_auth_failure_reasons_total",
            "Authentication failures keyed by reason.",
            "reason",
            &self.auth_failures_by_reason,
        );
        write_labeled_counter(
            &mut out,
            "observatory_api_rate_limit_rejections_total",
            "Rate-limit rejections keyed by reason.",
            "reason",
            &self.rate_limited_by_reason,
        );
        out
    }
}

fn write_labeled_counter(
    out: &mut String,
    name: &str,
    help: &str,
    label: &str,
    values: &BTreeMap<String, u64>,
) {
    writeln!(out, "# HELP {name} {help}").expect("writing to a String cannot fail");
    writeln!(out, "# TYPE {name} counter").expect("writing to a String cannot fail");
    for (key, value) in values {
        writeln!(out, "{name}{{{label}=\"{key}\"}} {value}")
            .expect("writing to a String cannot fail");
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    writeln!(out, "# HELP {name} {help}").expect("writing to a String cannot fail");
    writeln!(out, "# TYPE {name} counter").expect("writing to a String cannot fail");
    writeln!(out, "{name} {value}").expect("writing to a String cannot fail");
}

/// Monotonic counters shared by all requests to one [`crate::Api`].
#[derive(Debug, Default)]
pub struct Metrics {
    requests: AtomicU64,
    analyses: AtomicU64,
    errors: AtomicU64,
    rate_limited: AtomicU64,
    auth_failures: AtomicU64,
    security_events: SecurityEventCounters,
    requests_by_route_status: Mutex<BTreeMap<String, u64>>,
}

impl Metrics {
    /// Create an empty set of counters.
    #[must_use]
    pub fn new() -> Self {
        Metrics::default()
    }

    /// Record that a request was handled.
    pub fn record_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an outcome without route metadata.
    ///
    /// This compatibility wrapper retains the original public API. Router
    /// instrumentation should use [`Self::record_route_outcome`] instead.
    pub fn record_outcome(&self, status: u16, analysis: bool) {
        self.record_route_outcome("/api/v1/unknown", status, analysis, false);
    }

    /// Record the outcome of a request. `route` must be a normalized route
    /// template, not a raw request path. `analysis` marks a successful
    /// contract-analysis call and `auth_failure` marks a 401 response.
    pub fn record_route_outcome(
        &self,
        route: &str,
        status: u16,
        analysis: bool,
        auth_failure: bool,
    ) {
        if analysis {
            self.analyses.fetch_add(1, Ordering::Relaxed);
        }
        if status >= 400 {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
        if status == 429 {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        if auth_failure {
            self.auth_failures.fetch_add(1, Ordering::Relaxed);
        }
        let mut grouped = self
            .requests_by_route_status
            .lock()
            .expect("metrics route/status map poisoned");
        *grouped.entry(format!("{route} {status}")).or_default() += 1;
    }

    /// Count an authentication failure by fixed reason.
    ///
    /// This increments only the reason-keyed series; the aggregate
    /// `auth_failures_total` is maintained by [`Self::record_route_outcome`].
    pub fn record_auth_failure_reason(&self, reason: AuthFailureReason) {
        self.security_events.record_auth_failure(reason);
    }

    /// Count a rate-limit rejection by fixed reason.
    ///
    /// This increments only the reason-keyed series; the aggregate
    /// `rate_limited_total` is maintained by [`Self::record_route_outcome`].
    pub fn record_rate_limit_reason(&self, reason: RateLimitReason) {
        self.security_events.record_rate_limit(reason);
    }

    /// Take a consistent-enough snapshot of the counters.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            requests_total: self.requests.load(Ordering::Relaxed),
            analyses_total: self.analyses.load(Ordering::Relaxed),
            errors_total: self.errors.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited.load(Ordering::Relaxed),
        }
    }

    /// Take a snapshot including bounded route/status counters.
    #[must_use]
    pub fn snapshot_detail(&self) -> MetricsDetail {
        MetricsDetail {
            snapshot: self.snapshot(),
            requests_by_route_status: self
                .requests_by_route_status
                .lock()
                .expect("metrics route/status map poisoned")
                .clone(),
            auth_failures_total: self.auth_failures.load(Ordering::Relaxed),
            auth_failures_by_reason: self.security_events.auth_failures_by_reason(),
            rate_limited_by_reason: self.security_events.rate_limits_by_reason(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposition_has_help_type_and_values() {
        let snapshot = MetricsSnapshot {
            requests_total: 7,
            analyses_total: 3,
            errors_total: 2,
            rate_limited_total: 1,
        };
        let text = MetricsDetail {
            snapshot,
            requests_by_route_status: BTreeMap::new(),
            auth_failures_total: 0,
            auth_failures_by_reason: BTreeMap::new(),
            rate_limited_by_reason: BTreeMap::new(),
        }
        .to_prometheus();
        assert!(text.contains("# HELP observatory_api_requests_total"));
        assert!(text.contains("# TYPE observatory_api_requests_total counter"));
        assert!(text.contains("\nobservatory_api_requests_total 7\n"));
        assert!(text.contains("\nobservatory_api_rate_limited_total 1\n"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn exposition_is_deterministic() {
        let snapshot = MetricsSnapshot {
            requests_total: 1,
            analyses_total: 2,
            errors_total: 3,
            rate_limited_total: 4,
        };
        let detail = MetricsDetail {
            snapshot,
            requests_by_route_status: BTreeMap::new(),
            auth_failures_total: 5,
            auth_failures_by_reason: BTreeMap::from([("missing_credentials".to_string(), 5)]),
            rate_limited_by_reason: BTreeMap::from([("default_limit".to_string(), 4)]),
        };
        assert_eq!(detail.to_prometheus(), detail.to_prometheus());
    }

    #[test]
    fn counters_track_outcomes() {
        let metrics = Metrics::new();
        metrics.record_request();
        metrics.record_route_outcome("/api/v1/health", 200, true, false);
        metrics.record_request();
        metrics.record_route_outcome("/api/v1/health", 429, false, true);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.requests_total, 2);
        assert_eq!(snapshot.analyses_total, 1);
        assert_eq!(snapshot.errors_total, 1);
        assert_eq!(snapshot.rate_limited_total, 1);
        let detail = metrics.snapshot_detail();
        assert_eq!(detail.auth_failures_total, 1);
        assert_eq!(detail.requests_by_route_status["/api/v1/health 200"], 1);
        assert_eq!(detail.requests_by_route_status["/api/v1/health 429"], 1);
    }

    #[test]
    fn reason_counters_increment_and_expose_fixed_labels() {
        let metrics = Metrics::new();
        metrics.record_auth_failure_reason(AuthFailureReason::MissingCredentials);
        metrics.record_auth_failure_reason(AuthFailureReason::InvalidSecret);
        metrics.record_auth_failure_reason(AuthFailureReason::InvalidSecret);
        metrics.record_rate_limit_reason(RateLimitReason::DefaultLimit);
        metrics.record_rate_limit_reason(RateLimitReason::RouteLimit);

        let detail = metrics.snapshot_detail();
        assert_eq!(detail.auth_failures_by_reason["missing_credentials"], 1);
        assert_eq!(detail.auth_failures_by_reason["invalid_secret"], 2);
        assert_eq!(detail.auth_failures_by_reason["unknown_key"], 0);
        assert_eq!(detail.auth_failures_by_reason.len(), 5);
        assert_eq!(detail.rate_limited_by_reason["default_limit"], 1);
        assert_eq!(detail.rate_limited_by_reason["route_limit"], 1);
        assert_eq!(detail.rate_limited_by_reason.len(), 2);

        let text = detail.to_prometheus();
        assert!(text.contains(
            "observatory_api_auth_failure_reasons_total{reason=\"missing_credentials\"} 1"
        ));
        assert!(text
            .contains("observatory_api_auth_failure_reasons_total{reason=\"invalid_secret\"} 2"));
        assert!(
            text.contains("observatory_api_rate_limit_rejections_total{reason=\"route_limit\"} 1")
        );
        assert!(!text.contains("sco_"));
    }
}
