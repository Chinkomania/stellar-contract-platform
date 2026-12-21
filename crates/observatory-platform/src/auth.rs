//! API-key authentication.
//!
//! Keys are generated with OS randomness and stored only as SHA-256 hashes. The
//! plaintext key is returned exactly once, at creation. The record never
//! serializes the hash, so a leaked record cannot be replayed.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use observatory_core::error::redact_secrets;
use observatory_core::hash::sha256_hex;
use observatory_core::{ObservatoryError, Result};
use serde::Serialize;

use crate::rbac::{authorize_with_scopes, Permission, Role};

/// Prefix identifying an Observatory API key.
pub const KEY_PREFIX: &str = "sco";

/// Minimum interval between persisted `last_used_at` updates, in seconds.
pub const LAST_USED_PERSIST_INTERVAL_SECS: u64 = 60;

/// Current Unix timestamp in seconds.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Why a presented API key was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationFailure {
    /// Missing, malformed, or incorrect key material.
    Invalid,
    /// The key was revoked.
    Revoked,
    /// The key is past its `expires_at` timestamp.
    Expired,
}

/// A stored API-key record. The secret hash is never serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiKeyRecord {
    /// Public key identifier (also present in the plaintext key).
    pub id: String,
    /// SHA-256 of the secret. Excluded from serialization.
    #[serde(skip)]
    pub hash: String,
    /// The role granted to the key.
    pub role: Role,
    /// Optional subset of the role's permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<Permission>>,
    /// A human label.
    pub label: String,
    /// Whether the key has been revoked.
    pub revoked: bool,
    /// Last successful authentication timestamp in epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<u64>,
    /// Optional expiry timestamp in epoch seconds (the key is expired at
    /// `now_secs >= expires_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// The authenticated identity behind a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    /// The API-key id.
    pub key_id: String,
    /// The granted role.
    pub role: Role,
    /// Optional subset of the role's permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<Permission>>,
}

impl Principal {
    /// The permissions this principal can actually exercise.
    ///
    /// Scopes narrow the role, so the result is the intersection of the role's
    /// permissions and the optional scope list, derived from
    /// [`crate::rbac::authorize_with_scopes`].
    #[must_use]
    pub fn granted_permissions(&self) -> Vec<Permission> {
        Permission::ALL
            .iter()
            .copied()
            .filter(|permission| {
                authorize_with_scopes(self.role, self.scopes.as_deref(), *permission)
            })
            .collect()
    }
}

/// A pluggable API-key store.
///
/// Implementations must never store or log the plaintext key. The in-memory
/// backend is the default for tests; [`crate::store::FileKeyStore`] persists
/// only metadata and hashes so keys survive a restart.
pub trait KeyStore: Send + Sync {
    /// Generate a new key, returning the plaintext exactly once.
    fn generate(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
    ) -> Result<(String, ApiKeyRecord)>;
    /// Generate a new key with an optional expiry timestamp in epoch seconds.
    fn generate_with_expiry(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
        expires_at: Option<u64>,
    ) -> Result<(String, ApiKeyRecord)>;
    /// Insert a record from a pre-computed hash (fixtures/imports).
    fn insert_hashed(&mut self, id: &str, hash: &str, role: Role, label: &str) -> ApiKeyRecord;
    /// Register a key from its plaintext form.
    fn insert_plaintext(
        &mut self,
        plaintext: &str,
        role: Role,
        label: &str,
    ) -> Result<ApiKeyRecord>;
    /// Revoke a key by id.
    fn revoke(&mut self, id: &str) -> bool;
    /// Change a live key's role.
    fn set_role(&mut self, id: &str, role: Role) -> bool;
    /// Authenticate a presented key.
    fn authenticate(&self, provided: &str) -> Option<Principal>;
    /// Authenticate using an explicit clock, recording last-used on success.
    fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        let _ = now_secs;
        self.authenticate(provided)
    }
    /// Authenticate and report why a presented key was rejected.
    fn authenticate_check(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthenticationFailure> {
        self.authenticate_at(provided, now_secs)
            .ok_or(AuthenticationFailure::Invalid)
    }
    /// List key metadata, sorted by id. Records never serialize the hash.
    fn list(&self) -> Vec<ApiKeyRecord>;
    /// Number of stored keys.
    fn len(&self) -> usize;
    /// Whether the store is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// An in-memory API-key store.
#[derive(Debug, Default)]
pub struct ApiKeyStore {
    keys: BTreeMap<String, ApiKeyRecord>,
    last_used: Mutex<BTreeMap<String, u64>>,
}

impl ApiKeyStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        ApiKeyStore::default()
    }

    /// Generate a new key for `role`. Returns `(plaintext, record)`.
    ///
    /// The plaintext is shown once and never stored. `scopes` narrows the role
    /// when present; callers are expected to validate it against the role first.
    pub fn generate(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
    ) -> Result<(String, ApiKeyRecord)> {
        self.generate_with_expiry(role, label, scopes, None)
    }

    /// Generate a new key with an optional expiry timestamp in epoch seconds.
    pub fn generate_with_expiry(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
        expires_at: Option<u64>,
    ) -> Result<(String, ApiKeyRecord)> {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret)
            .map_err(|error| ObservatoryError::internal(format!("randomness failure: {error}")))?;
        let secret_hex = hex::encode(secret);
        let id = sha256_hex(format!("{label}:{secret_hex}").as_bytes())[..16].to_string();
        let plaintext = format!("{KEY_PREFIX}_{id}_{secret_hex}");
        let record = ApiKeyRecord {
            id: id.clone(),
            hash: sha256_hex(secret_hex.as_bytes()),
            role,
            scopes,
            label: label.to_string(),
            revoked: false,
            last_used_at: None,
            expires_at,
        };
        self.keys.insert(id, record.clone());
        Ok((plaintext, record))
    }

    /// Insert a record directly (for fixtures and imports).
    pub fn insert_hashed(
        &mut self,
        id: impl Into<String>,
        hash: impl Into<String>,
        role: Role,
        label: &str,
    ) -> ApiKeyRecord {
        let record = ApiKeyRecord {
            id: id.into(),
            hash: hash.into(),
            role,
            scopes: None,
            label: label.to_string(),
            revoked: false,
            last_used_at: None,
            expires_at: None,
        };
        self.keys.insert(record.id.clone(), record.clone());
        record
    }

    /// Insert a complete record, including its revocation state.
    ///
    /// Used when loading a persistent backend. The hash is expected to be an
    /// already-computed SHA-256 digest.
    pub fn insert_record(&mut self, record: ApiKeyRecord) -> ApiKeyRecord {
        if let Some(last_used_at) = record.last_used_at {
            self.last_used
                .lock()
                .expect("last-used map poisoned")
                .insert(record.id.clone(), last_used_at);
        }
        self.keys.insert(record.id.clone(), record.clone());
        record
    }

    /// Register a key from its plaintext form (`sco_<id>_<secret>`).
    ///
    /// Only the hash is stored. This is how a server is configured with keys
    /// without a persistence layer.
    pub fn insert_plaintext(
        &mut self,
        plaintext: &str,
        role: Role,
        label: &str,
    ) -> Result<ApiKeyRecord> {
        let redacted = redact_secrets(plaintext.trim());
        let mut parts = plaintext.trim().splitn(3, '_');
        if parts.next() != Some(KEY_PREFIX) {
            return Err(ObservatoryError::invalid(format!(
                "API key `{redacted}` must start with `sco_`"
            )));
        }
        let id = parts
            .next()
            .ok_or_else(|| ObservatoryError::invalid("API key is missing its id"))?
            .to_string();
        let secret = parts
            .next()
            .ok_or_else(|| ObservatoryError::invalid("API key is missing its secret"))?;
        let record = ApiKeyRecord {
            id: id.clone(),
            hash: sha256_hex(secret.as_bytes()),
            role,
            scopes: None,
            label: label.to_string(),
            revoked: false,
            last_used_at: None,
            expires_at: None,
        };
        self.keys.insert(id, record.clone());
        Ok(record)
    }

    /// Change a live key's role. Returns whether the key was updated.
    pub fn set_role(&mut self, id: &str, role: Role) -> bool {
        match self.keys.get_mut(id) {
            Some(record) if !record.revoked => {
                record.role = role;
                true
            }
            _ => false,
        }
    }

    /// Revoke a key by id. Returns whether a key was revoked.
    pub fn revoke(&mut self, id: &str) -> bool {
        match self.keys.get_mut(id) {
            Some(record) => {
                record.revoked = true;
                true
            }
            None => false,
        }
    }

    /// Key metadata, sorted by id.
    ///
    /// The returned records carry the hash in memory, but [`ApiKeyRecord`]
    /// skips it during serialization.
    #[must_use]
    pub fn list(&self) -> Vec<ApiKeyRecord> {
        let last_used = self.last_used.lock().expect("last-used map poisoned");
        let mut records: Vec<ApiKeyRecord> = self.keys.values().cloned().collect();
        for record in &mut records {
            if let Some(timestamp) = last_used.get(&record.id) {
                record.last_used_at = Some(*timestamp);
            }
        }
        records
    }

    /// The number of stored keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Authenticate a presented key, returning the principal on success.
    #[must_use]
    pub fn authenticate(&self, provided: &str) -> Option<Principal> {
        self.authenticate_at(provided, current_unix_secs())
    }

    /// Authenticate using an explicit clock, recording last-used on success.
    #[must_use]
    pub fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        self.authenticate_check(provided, now_secs).ok()
    }

    /// Authenticate and report why a presented key was rejected.
    pub fn authenticate_check(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthenticationFailure> {
        let mut parts = provided.trim().splitn(3, '_');
        if parts.next() != Some(KEY_PREFIX) {
            return Err(AuthenticationFailure::Invalid);
        }
        let id = parts.next().ok_or(AuthenticationFailure::Invalid)?;
        let secret = parts.next().ok_or(AuthenticationFailure::Invalid)?;
        let record = self.keys.get(id).ok_or(AuthenticationFailure::Invalid)?;
        if sha256_hex(secret.as_bytes()) != record.hash {
            return Err(AuthenticationFailure::Invalid);
        }
        if record.revoked {
            return Err(AuthenticationFailure::Revoked);
        }
        if record
            .expires_at
            .is_some_and(|expires_at| now_secs >= expires_at)
        {
            return Err(AuthenticationFailure::Expired);
        }
        self.last_used
            .lock()
            .expect("last-used map poisoned")
            .insert(record.id.clone(), now_secs);
        Ok(Principal {
            key_id: record.id.clone(),
            role: record.role,
            scopes: record.scopes.clone(),
        })
    }
}

impl KeyStore for ApiKeyStore {
    fn generate(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
    ) -> Result<(String, ApiKeyRecord)> {
        ApiKeyStore::generate(self, role, label, scopes)
    }

    fn generate_with_expiry(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
        expires_at: Option<u64>,
    ) -> Result<(String, ApiKeyRecord)> {
        ApiKeyStore::generate_with_expiry(self, role, label, scopes, expires_at)
    }

    fn insert_hashed(&mut self, id: &str, hash: &str, role: Role, label: &str) -> ApiKeyRecord {
        ApiKeyStore::insert_hashed(self, id, hash, role, label)
    }

    fn insert_plaintext(
        &mut self,
        plaintext: &str,
        role: Role,
        label: &str,
    ) -> Result<ApiKeyRecord> {
        ApiKeyStore::insert_plaintext(self, plaintext, role, label)
    }

    fn revoke(&mut self, id: &str) -> bool {
        ApiKeyStore::revoke(self, id)
    }

    fn set_role(&mut self, id: &str, role: Role) -> bool {
        ApiKeyStore::set_role(self, id, role)
    }

    fn authenticate(&self, provided: &str) -> Option<Principal> {
        ApiKeyStore::authenticate(self, provided)
    }

    fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        ApiKeyStore::authenticate_at(self, provided, now_secs)
    }

    fn authenticate_check(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthenticationFailure> {
        ApiKeyStore::authenticate_check(self, provided, now_secs)
    }

    fn list(&self) -> Vec<ApiKeyRecord> {
        ApiKeyStore::list(self)
    }

    fn len(&self) -> usize {
        ApiKeyStore::len(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_authenticate() {
        let mut store = ApiKeyStore::new();
        let (plaintext, record) = store.generate(Role::Developer, "ci", None).unwrap();
        assert!(plaintext.starts_with("sco_"));
        let principal = store.authenticate(&plaintext).unwrap();
        assert_eq!(principal.key_id, record.id);
        assert_eq!(principal.role, Role::Developer);
    }

    #[test]
    fn wrong_secret_and_prefix_fail() {
        let mut store = ApiKeyStore::new();
        let (_, record) = store.generate(Role::Viewer, "x", None).unwrap();
        assert!(store.authenticate("sco_wrong_deadbeef").is_none());
        assert!(store.authenticate("nope").is_none());
        let forged = format!("sco_{}_00", record.id);
        assert!(store.authenticate(&forged).is_none());
    }

    #[test]
    fn revoked_keys_fail() {
        let mut store = ApiKeyStore::new();
        let (plaintext, record) = store.generate(Role::Admin, "ops", None).unwrap();
        assert!(store.revoke(&record.id));
        assert!(store.authenticate(&plaintext).is_none());
        assert!(!store.revoke("missing"));
    }

    #[test]
    fn records_never_serialize_the_hash() {
        let mut store = ApiKeyStore::new();
        let (_, record) = store.generate(Role::Viewer, "x", None).unwrap();
        let json = serde_json::to_string(&record).unwrap();
        assert!(!json.contains(&record.hash));
        assert!(!json.contains("hash"));
    }

    #[test]
    fn auth_errors_and_logs_never_echo_the_presented_key() {
        let presented = "https://user:pass@example.org/rpc?api_key=SECRET";
        let mut store = ApiKeyStore::new();
        let rendered = store
            .insert_plaintext(presented, Role::Viewer, "bad")
            .unwrap_err()
            .to_string();
        for secret in ["user", "pass", "SECRET", presented] {
            assert!(!rendered.contains(secret), "{rendered}");
        }

        let (plaintext, record) = store.generate(Role::Viewer, "ci", None).unwrap();
        assert!(!format!("{record:?}").contains(&plaintext));
        assert!(!format!("{:?}", store.authenticate(&plaintext)).contains(&plaintext));
    }

    #[test]
    fn scopes_survive_authentication() {
        let mut store = ApiKeyStore::new();
        let (plaintext, record) = store
            .generate(Role::Developer, "ci", Some(vec![Permission::RunAnalysis]))
            .unwrap();
        let principal = store.authenticate(&plaintext).unwrap();
        assert_eq!(principal.role, record.role);
        assert_eq!(principal.scopes, Some(vec![Permission::RunAnalysis]));
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("run_analysis"));
    }
}
