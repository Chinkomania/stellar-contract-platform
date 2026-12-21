//! Bounded counters for security-relevant events.
//!
//! Authentication failures and rate-limit rejections are counted by fixed,
//! secret-free reason keys. The reason sets are closed enums backed by arrays,
//! so arbitrary request input can never grow the number of tracked series.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Why an authentication attempt failed.
///
/// Labels are fixed and never derived from presented credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthFailureReason {
    /// No API key was presented.
    MissingCredentials,
    /// The presented value does not have the shape of an API key.
    MalformedKey,
    /// The key id is not present in the store.
    UnknownKey,
    /// The key id exists but has been revoked.
    RevokedKey,
    /// The key id exists but the secret does not match.
    InvalidSecret,
}

impl AuthFailureReason {
    /// Every supported reason, in stable label order.
    pub const ALL: [Self; 5] = [
        Self::MissingCredentials,
        Self::MalformedKey,
        Self::UnknownKey,
        Self::RevokedKey,
        Self::InvalidSecret,
    ];

    /// The stable, secret-free label used in metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingCredentials => "missing_credentials",
            Self::MalformedKey => "malformed_key",
            Self::UnknownKey => "unknown_key",
            Self::RevokedKey => "revoked_key",
            Self::InvalidSecret => "invalid_secret",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::MissingCredentials => 0,
            Self::MalformedKey => 1,
            Self::UnknownKey => 2,
            Self::RevokedKey => 3,
            Self::InvalidSecret => 4,
        }
    }
}

/// Why a request was rejected by the rate limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RateLimitReason {
    /// The global rate limit applied.
    DefaultLimit,
    /// A per-route configured limit applied.
    RouteLimit,
}

impl RateLimitReason {
    /// Every supported reason, in stable label order.
    pub const ALL: [Self; 2] = [Self::DefaultLimit, Self::RouteLimit];

    /// The stable, secret-free label used in metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultLimit => "default_limit",
            Self::RouteLimit => "route_limit",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::DefaultLimit => 0,
            Self::RouteLimit => 1,
        }
    }
}

/// Process-local counters for authentication and rate-limit events.
///
/// The underlying storage is sized by the closed reason enums, so the number
/// of counter slots is constant regardless of request volume or input.
#[derive(Debug)]
pub struct SecurityEventCounters {
    auth_failures: [AtomicU64; AuthFailureReason::ALL.len()],
    rate_limits: [AtomicU64; RateLimitReason::ALL.len()],
}

impl Default for SecurityEventCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityEventCounters {
    /// Create counters with every reason at zero.
    #[must_use]
    pub fn new() -> Self {
        SecurityEventCounters {
            auth_failures: std::array::from_fn(|_| AtomicU64::new(0)),
            rate_limits: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Increment the authentication-failure counter for `reason`.
    pub fn record_auth_failure(&self, reason: AuthFailureReason) {
        self.auth_failures[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the rate-limit rejection counter for `reason`.
    pub fn record_rate_limit(&self, reason: RateLimitReason) {
        self.rate_limits[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// The count for one authentication-failure reason.
    #[must_use]
    pub fn auth_failure_count(&self, reason: AuthFailureReason) -> u64 {
        self.auth_failures[reason.index()].load(Ordering::Relaxed)
    }

    /// The count for one rate-limit rejection reason.
    #[must_use]
    pub fn rate_limit_count(&self, reason: RateLimitReason) -> u64 {
        self.rate_limits[reason.index()].load(Ordering::Relaxed)
    }

    /// A snapshot of authentication failures keyed by fixed reason label.
    #[must_use]
    pub fn auth_failures_by_reason(&self) -> BTreeMap<String, u64> {
        AuthFailureReason::ALL
            .into_iter()
            .map(|reason| (reason.as_str().to_string(), self.auth_failure_count(reason)))
            .collect()
    }

    /// A snapshot of rate-limit rejections keyed by fixed reason label.
    #[must_use]
    pub fn rate_limits_by_reason(&self) -> BTreeMap<String, u64> {
        RateLimitReason::ALL
            .into_iter()
            .map(|reason| (reason.as_str().to_string(), self.rate_limit_count(reason)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_authentication_failures_per_reason() {
        let counters = SecurityEventCounters::new();
        counters.record_auth_failure(AuthFailureReason::MissingCredentials);
        counters.record_auth_failure(AuthFailureReason::InvalidSecret);
        counters.record_auth_failure(AuthFailureReason::InvalidSecret);

        assert_eq!(
            counters.auth_failure_count(AuthFailureReason::MissingCredentials),
            1
        );
        assert_eq!(
            counters.auth_failure_count(AuthFailureReason::InvalidSecret),
            2
        );
        assert_eq!(
            counters.auth_failure_count(AuthFailureReason::RevokedKey),
            0
        );
        let snapshot = counters.auth_failures_by_reason();
        assert_eq!(snapshot["missing_credentials"], 1);
        assert_eq!(snapshot["invalid_secret"], 2);
        assert_eq!(snapshot["unknown_key"], 0);
    }

    #[test]
    fn counts_rate_limit_rejections_per_reason() {
        let counters = SecurityEventCounters::new();
        counters.record_rate_limit(RateLimitReason::DefaultLimit);
        counters.record_rate_limit(RateLimitReason::RouteLimit);
        counters.record_rate_limit(RateLimitReason::RouteLimit);

        assert_eq!(counters.rate_limit_count(RateLimitReason::DefaultLimit), 1);
        assert_eq!(counters.rate_limit_count(RateLimitReason::RouteLimit), 2);
        let snapshot = counters.rate_limits_by_reason();
        assert_eq!(snapshot["default_limit"], 1);
        assert_eq!(snapshot["route_limit"], 2);
    }

    #[test]
    fn reason_keys_are_bounded_and_all_labels_are_covered() {
        let counters = SecurityEventCounters::new();
        for _ in 0..10 {
            for reason in AuthFailureReason::ALL {
                counters.record_auth_failure(reason);
            }
            for reason in RateLimitReason::ALL {
                counters.record_rate_limit(reason);
            }
        }
        let auth = counters.auth_failures_by_reason();
        assert_eq!(auth.len(), AuthFailureReason::ALL.len());
        assert_eq!(auth.len(), 5);
        for reason in AuthFailureReason::ALL {
            assert_eq!(auth[reason.as_str()], 10);
        }
        let limited = counters.rate_limits_by_reason();
        assert_eq!(limited.len(), RateLimitReason::ALL.len());
        assert_eq!(limited.len(), 2);
        for reason in RateLimitReason::ALL {
            assert_eq!(limited[reason.as_str()], 10);
        }
    }

    #[test]
    fn labels_never_look_like_key_material() {
        for reason in AuthFailureReason::ALL {
            assert!(!reason.as_str().contains("sco_"));
            assert!(!reason.as_str().contains(' '));
        }
        for reason in RateLimitReason::ALL {
            assert!(!reason.as_str().contains("sco_"));
            assert!(!reason.as_str().contains(' '));
        }
    }
}
