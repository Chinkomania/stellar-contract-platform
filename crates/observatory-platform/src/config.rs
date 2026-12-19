//! Platform configuration with strict validation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use observatory_core::{Network, ObservatoryError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ratelimit::RateLimitConfig;

pub use observatory_audit::AuditConfig;

/// The API version prefix.
pub const API_PREFIX: &str = "/api/v1";

/// The Prometheus metrics endpoint path.
pub const METRICS_PATH: &str = "/api/v1/metrics";

/// The machine-readable error catalog endpoint path.
pub const ERRORS_PATH: &str = "/api/v1/errors";

/// The declared API routes: `(method, path)`.
///
/// This is the single route table shared by the API router and configuration
/// validation; the API crate re-exports it as `ROUTES`.
pub const API_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/readiness"),
    ("GET", "/api/v1/version"),
    ("GET", METRICS_PATH),
    ("GET", ERRORS_PATH),
    ("POST", "/api/v1/contracts/inspect"),
    ("POST", "/api/v1/contracts/spec"),
    ("POST", "/api/v1/contracts/diff"),
    ("POST", "/api/v1/contracts/compatibility"),
    ("POST", "/api/v1/contracts/fingerprint"),
    ("POST", "/api/v1/contracts/security"),
    ("POST", "/api/v1/contracts/events"),
    ("POST", "/api/v1/jobs"),
    ("GET", "/api/v1/jobs"),
    ("POST", "/api/v1/jobs/cancel"),
    ("GET", "/api/v1/audit/events"),
    ("POST", "/api/v1/keys"),
    ("GET", "/api/v1/keys"),
    ("DELETE", "/api/v1/keys/{id}"),
    ("POST", "/api/v1/webhooks"),
    ("GET", "/api/v1/webhooks"),
    ("GET", "/api/v1/webhooks/{id}"),
    ("PATCH", "/api/v1/webhooks/{id}"),
    ("DELETE", "/api/v1/webhooks/{id}"),
];

/// Normalize a configured route-limit key to its canonical `/api/v1/...` form.
///
/// Leading and trailing slashes are optional, and the `/api/v1` prefix may be
/// omitted: `contracts/inspect`, `/contracts/inspect/`, and
/// `/api/v1/contracts/inspect/` all normalize to `/api/v1/contracts/inspect`.
#[must_use]
pub fn normalize_api_route_key(key: &str) -> String {
    let trimmed = key.trim().trim_end_matches('/');
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if with_leading == API_PREFIX || with_leading.starts_with(&format!("{API_PREFIX}/")) {
        with_leading
    } else {
        format!("{API_PREFIX}{with_leading}")
    }
}

/// Whether a configured route-limit key names a declared API route.
#[must_use]
pub fn is_known_api_route_key(key: &str) -> bool {
    let normalized = normalize_api_route_key(key);
    API_ROUTES.iter().any(|(_, path)| *path == normalized)
}

/// Reject configured route-limit keys that do not match any declared API route.
pub fn validate_api_route_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let invalid: Vec<&str> = keys
        .into_iter()
        .filter(|key| !is_known_api_route_key(key))
        .collect();
    if invalid.is_empty() {
        return Ok(());
    }
    let mut valid: Vec<&str> = Vec::new();
    for (_, path) in API_ROUTES {
        if !valid.contains(path) {
            valid.push(path);
        }
    }
    let invalid = invalid
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(ObservatoryError::invalid(format!(
        "unknown api.route_limits key(s): {invalid}; accepted forms are `/api/v1/<route>`, `/<route>`, or `<route>` (leading/trailing slashes optional); valid routes: {}",
        valid.join(", ")
    )))
}

/// Whether a configured route key (possibly a `{param}` pattern) matches a path.
fn api_route_matches(pattern: &str, path: &str) -> bool {
    let pattern = normalize_api_route_key(pattern);
    let path = normalize_api_route_key(path);
    if pattern == path {
        return true;
    }
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let path_segments: Vec<&str> = path.split('/').collect();
    pattern_segments.len() == path_segments.len()
        && pattern_segments
            .iter()
            .zip(&path_segments)
            .all(|(expected, actual)| {
                (expected.starts_with('{') && expected.ends_with('}') && !actual.is_empty())
                    || expected == actual
            })
}

/// Configuration for the platform/API layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    /// Whether analysis endpoints require authentication.
    #[serde(default = "default_true")]
    pub require_auth: bool,
    /// Default rate limit applied to any route without an override.
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// Optional per-route limits, keyed by API route pattern.
    ///
    /// Keys may omit the `/api/v1` prefix and optional leading/trailing
    /// slashes. A route not listed here falls back to [PlatformConfig::rate_limit].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub route_limits: BTreeMap<String, RateLimitConfig>,
    /// Cross-origin resource sharing policy. Denies all origins by default.
    #[serde(default)]
    pub cors: CorsConfig,
    /// Optional file path for persistent webhook subscriptions. Absent keeps
    /// the in-memory store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_store_path: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

impl Default for PlatformConfig {
    fn default() -> Self {
        PlatformConfig {
            require_auth: true,
            rate_limit: RateLimitConfig::default(),
            route_limits: BTreeMap::new(),
            cors: CorsConfig::default(),
            webhook_store_path: None,
        }
    }
}

/// A named configuration profile with per-network overrides.
///
/// Profiles are keyed by a network name (`public`, `testnet`, or `futurenet`)
/// and selected explicitly through `--profile` or the `profile` field. Every
/// override is optional; an omitted field keeps the base configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfile {
    /// Overrides `rpc.endpoint` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Overrides `analysis.compatibility.policy` when the profile is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

impl NetworkProfile {
    /// Validate the profile's overrides without applying them.
    pub fn validate(&self) -> Result<()> {
        if let Some(endpoint) = &self.endpoint {
            let _ = observatory_rpc::Endpoint::parse(endpoint)?;
        }
        if let Some(policy) = &self.policy {
            match policy.as_str() {
                "strict" | "lenient" => {}
                other => {
                    return Err(ObservatoryError::invalid(format!(
                        "unknown compatibility policy `{other}` in profile; \
                         expected strict or lenient"
                    )))
                }
            }
        }
        Ok(())
    }
}

/// Validate that `name` can be used as a profile key.
///
/// Profile keys are network labels, so a typo is rejected instead of silently
/// creating a profile that never matches a network.
pub fn validate_profile_name(name: &str) -> Result<()> {
    name.parse::<Network>().map(|_| ())
}

/// A secure-by-default CORS policy.
///
/// An empty `allowed_origins` list denies every cross-origin request. Credentials
/// are never enabled, so a wildcard origin can never be combined with cookies or
/// authorization state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Exact origins that may make cross-origin requests.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Methods advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Request headers advertised to allowed origins during preflight.
    #[serde(default)]
    pub allowed_headers: Vec<String>,
}

impl CorsConfig {
    /// Whether `origin` may make cross-origin requests.
    #[must_use]
    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        self.allowed_origins
            .iter()
            .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(origin))
    }

    /// Whether a wildcard origin is configured.
    #[must_use]
    pub fn allows_any_origin(&self) -> bool {
        self.allowed_origins.iter().any(|origin| origin == "*")
    }

    /// Whether credentialed requests are enabled.
    ///
    /// This implementation never advertises `Access-Control-Allow-Credentials`,
    /// which keeps wildcard origins safe.
    #[must_use]
    pub fn credentials_allowed(&self) -> bool {
        false
    }

    /// The methods advertised during preflight.
    #[must_use]
    pub fn methods(&self) -> Vec<String> {
        if self.allowed_methods.is_empty() {
            ["GET", "POST", "PATCH", "DELETE", "OPTIONS"]
                .iter()
                .map(|method| (*method).to_string())
                .collect()
        } else {
            self.allowed_methods.clone()
        }
    }

    /// The headers advertised during preflight.
    #[must_use]
    pub fn headers(&self) -> Vec<String> {
        if self.allowed_headers.is_empty() {
            ["content-type", "authorization", "x-api-key"]
                .iter()
                .map(|header| (*header).to_string())
                .collect()
        } else {
            self.allowed_headers.clone()
        }
    }
}

impl PlatformConfig {
    /// Parse configuration from a JSON value, rejecting unknown fields.
    pub fn from_json(value: &Value) -> Result<Self> {
        let config: Self = serde_json::from_value(value.clone()).map_err(|error| {
            ObservatoryError::invalid(format!("invalid platform configuration: {error}"))
        })?;
        validate_api_route_keys(config.route_limits.keys().map(String::as_str))?;
        Ok(config)
    }

    /// The effective limit for path.
    ///
    /// Exact-path overrides win, then matching `{param}` route patterns;
    /// otherwise the global default applies. Keys and paths are normalized to
    /// `/api/v1/...` form so documented key forms enforce the same limit.
    #[must_use]
    pub fn rate_limit_for(&self, path: &str) -> RateLimitConfig {
        let path = normalize_api_route_key(path);
        if let Some(limit) = self.route_limits.get(&path) {
            return *limit;
        }
        self.route_limits
            .iter()
            .find(|(pattern, _)| api_route_matches(pattern, &path))
            .map(|(_, limit)| *limit)
            .unwrap_or(self.rate_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_sane() {
        let config = PlatformConfig::default();
        assert!(config.require_auth);
        assert_eq!(config.rate_limit.limit, 120);
    }

    #[test]
    fn parses_valid_configuration() {
        let config = PlatformConfig::from_json(&json!({
            "require_auth": false,
            "rate_limit": { "limit": 10, "window_secs": 30 }
        }))
        .unwrap();
        assert!(!config.require_auth);
        assert_eq!(config.rate_limit.limit, 10);
    }

    #[test]
    fn rejects_unknown_fields() {
        let error = PlatformConfig::from_json(&json!({ "unknown": true })).unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
    }

    #[test]
    fn cors_denies_by_default() {
        let config = PlatformConfig::default();
        assert!(!config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }

    #[test]
    fn parses_cors_allow_list() {
        let config = PlatformConfig::from_json(&json!({
            "cors": {
                "allowed_origins": ["https://app.example.com"],
                "allowed_methods": ["GET", "POST"],
                "allowed_headers": ["content-type"]
            }
        }))
        .unwrap();
        assert!(config.cors.is_allowed_origin("https://app.example.com"));
        assert!(!config.cors.is_allowed_origin("https://evil.example.com"));
        assert_eq!(config.cors.methods(), vec!["GET", "POST"]);
        assert_eq!(config.cors.headers(), vec!["content-type"]);
    }

    #[test]
    fn selecting_a_profile_applies_its_overrides() {
        let config = crate::ProjectConfig::parse(
            "analysis:\n  compatibility:\n    policy: strict\n\
             rpc:\n  endpoint: https://base.example.org\n\
             profiles:\n  testnet:\n    endpoint: https://testnet.example.org\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();

        assert!(
            !config
                .compatibility_policy_for(Some("testnet"))
                .unwrap()
                .function_removal_is_breaking
        );
        assert_eq!(
            config.rpc_endpoint_for(Some("testnet")).unwrap(),
            Some("https://testnet.example.org")
        );

        // Without a selection the base configuration still applies.
        assert!(
            config
                .compatibility_policy_for(None)
                .unwrap()
                .function_removal_is_breaking
        );
        assert_eq!(
            config.rpc_endpoint_for(None).unwrap(),
            Some("https://base.example.org")
        );
    }

    #[test]
    fn configured_default_profile_is_selected() {
        let config = crate::ProjectConfig::parse(
            "profile: public\nprofiles:\n  public:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap();
        assert!(
            !config
                .compatibility_policy_for(None)
                .unwrap()
                .function_removal_is_breaking
        );
    }

    #[test]
    fn rejects_malformed_profile_names() {
        let error = crate::ProjectConfig::parse(
            "profiles:\n  devnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        assert!(error.to_string().contains("unknown network `devnet`"));
    }

    #[test]
    fn rejects_unknown_selected_profile() {
        let error = crate::ProjectConfig::parse(
            "profile: mainnet\nprofiles:\n  testnet:\n    policy: lenient\n",
            crate::ConfigFormat::Yaml,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown profile `mainnet`"));

        let config = crate::ProjectConfig::parse("{}", crate::ConfigFormat::Yaml).unwrap();
        let error = config.selected_profile(Some("testnet")).unwrap_err();
        assert!(error.to_string().contains("unknown profile `testnet`"));
    }

    #[test]
    fn rejects_invalid_profile_overrides() {
        for yaml in [
            "profiles:\n  testnet:\n    policy: wild\n",
            "profiles:\n  testnet:\n    endpoint: not-a-url\n",
        ] {
            let error = crate::ProjectConfig::parse(yaml, crate::ConfigFormat::Yaml).unwrap_err();
            assert!(matches!(error, ObservatoryError::InvalidInput(_)), "{yaml}");
        }
    }

    #[test]
    fn validates_route_limit_keys_with_documented_forms() {
        for key in [
            "/api/v1/contracts/inspect",
            "contracts/inspect",
            "/contracts/inspect",
            "/api/v1/contracts/inspect/",
            "contracts/inspect/",
            "/api/v1/webhooks/{id}",
        ] {
            validate_api_route_keys([key]).unwrap_or_else(|error| panic!("{key}: {error}"));
        }
        assert_eq!(
            normalize_api_route_key("contracts/inspect/"),
            "/api/v1/contracts/inspect"
        );
        assert_eq!(
            normalize_api_route_key("/api/v1/webhooks/{id}"),
            "/api/v1/webhooks/{id}"
        );
    }

    #[test]
    fn rejects_unknown_route_limit_keys_naming_all_of_them() {
        let error = validate_api_route_keys([
            "/api/v1/contracts/inspct",
            "contracts/inspect/extra",
            "/api/v1/contracts/inspect",
        ])
        .unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        let message = error.to_string();
        assert!(message.contains("/api/v1/contracts/inspct"), "{message}");
        assert!(message.contains("contracts/inspect/extra"), "{message}");
        assert!(message.contains("valid routes:"), "{message}");
        assert!(message.contains("/api/v1/contracts/inspect"), "{message}");
    }

    #[test]
    fn platform_config_rejects_unknown_route_limits_and_enforces_forms() {
        let error = PlatformConfig::from_json(&json!({
            "route_limits": { "/api/v1/contracts/inspct": { "limit": 1, "window_secs": 60 } }
        }))
        .unwrap_err();
        assert!(error.to_string().contains("/api/v1/contracts/inspct"));

        let config = PlatformConfig::from_json(&json!({
            "rate_limit": { "limit": 100, "window_secs": 60 },
            "route_limits": {
                "contracts/inspect/": { "limit": 1, "window_secs": 60 },
                "/webhooks/{id}/": { "limit": 2, "window_secs": 60 }
            }
        }))
        .unwrap();
        assert_eq!(config.rate_limit_for("/api/v1/contracts/inspect").limit, 1);
        assert_eq!(config.rate_limit_for("/api/v1/webhooks/abc").limit, 2);
        assert_eq!(config.rate_limit_for("/api/v1/health").limit, 100);
    }

    #[test]
    fn wildcard_origin_never_enables_credentials() {
        let config = PlatformConfig::from_json(&json!({
            "cors": { "allowed_origins": ["*"] }
        }))
        .unwrap();
        assert!(config.cors.allows_any_origin());
        assert!(!config.cors.credentials_allowed());
    }
}
