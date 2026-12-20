//! API-key authentication.
//!
//! Keys are generated with OS randomness and stored only as SHA-256 hashes. The
//! plaintext key is returned exactly once, at creation. The record never
//! serializes the hash, so a leaked record cannot be replayed.

use std::collections::BTreeMap;

use observatory_core::error::redact_secrets;
use observatory_core::hash::sha256_hex;
use observatory_core::{ObservatoryError, Result};
use serde::Serialize;

use crate::rbac::{Permission, Role};
use crate::security_events::AuthFailureReason;

/// Prefix identifying an Observatory API key.
pub const KEY_PREFIX: &str = "sco";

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
    /// Optional Unix timestamp (seconds) at which the key stops authenticating.
    ///
    /// Set on the old key during a rotation with a grace period. Absent for
    /// keys that never expire.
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
    /// Rotate a live key by id, returning a replacement with a fresh secret
    /// that inherits the old key's role, scopes, and label.
    ///
    /// When `grace_secs` is `Some(seconds)` with `seconds > 0`, the old key
    /// remains authenticatable until `now_secs + seconds` and is rejected
    /// thereafter. Otherwise the old key is revoked immediately. Returns
    /// `Ok(None)` when the id is unknown or no longer active.
    ///
    /// The default implementation revokes immediately; stores that persist
    /// expiry metadata override it to honor the grace period.
    fn rotate(
        &mut self,
        id: &str,
        grace_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<Option<(String, ApiKeyRecord)>> {
        let _ = grace_secs;
        let Some(old) = self
            .list()
            .into_iter()
            .find(|record| record.id == id && !record.revoked && !record.is_expired_at(now_secs))
        else {
            return Ok(None);
        };
        let (plaintext, record) = self.generate(old.role, &old.label, old.scopes)?;
        self.revoke(id);
        Ok(Some((plaintext, record)))
    }
    /// Authenticate a presented key.
    fn authenticate(&self, provided: &str) -> Option<Principal>;
    /// Authenticate a presented key at `now_secs`, honoring expiry windows.
    fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        self.authenticate_detailed_at(provided, now_secs).ok()
    }
    /// Authenticate a presented key, classifying failures by fixed reason.
    ///
    /// The default implementation checks the stored record for revocation and
    /// expiry after [`Self::authenticate`]; stores that can classify failures
    /// more precisely should override it. Reasons never carry credential
    /// material.
    fn authenticate_detailed(
        &self,
        provided: &str,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        self.authenticate_detailed_at(provided, 0)
    }
    /// Authenticate a presented key at `now_secs`, classifying failures by
    /// fixed reason.
    fn authenticate_detailed_at(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        let principal = self
            .authenticate(provided)
            .ok_or(AuthFailureReason::InvalidSecret)?;
        let record = self
            .list()
            .into_iter()
            .find(|record| record.id == principal.key_id)
            .ok_or(AuthFailureReason::UnknownKey)?;
        if record.revoked {
            return Err(AuthFailureReason::RevokedKey);
        }
        if record.is_expired_at(now_secs) {
            return Err(AuthFailureReason::RevokedKey);
        }
        Ok(principal)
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
            expires_at: None,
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
        self.keys.values().cloned().collect()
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

    /// Rotate a live key, returning a replacement with a freshly generated
    /// secret that inherits the old key's role, scopes, and label.
    ///
    /// With a positive `grace_secs`, the old key stays valid until
    /// `now_secs + grace_secs` and is rejected afterwards. Without a grace
    /// period (or with zero), the old key is revoked immediately. Returns
    /// `Ok(None)` for an unknown, revoked, or already-expired key.
    pub fn rotate(
        &mut self,
        id: &str,
        grace_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<Option<(String, ApiKeyRecord)>> {
        let Some(old) = self
            .keys
            .get(id)
            .filter(|record| !record.revoked && !record.is_expired_at(now_secs))
            .cloned()
        else {
            return Ok(None);
        };
        let (plaintext, record) = self.generate(old.role, &old.label, old.scopes)?;
        if let Some(existing) = self.keys.get_mut(id) {
            match grace_secs {
                Some(grace) if grace > 0 => {
                    let expires_at = now_secs.saturating_add(grace);
                    existing.expires_at = Some(match old.expires_at {
                        Some(previous) => previous.min(expires_at),
                        None => expires_at,
                    });
                }
                _ => existing.revoked = true,
            }
        }
        Ok(Some((plaintext, record)))
    }

    /// Authenticate a presented key, returning the principal on success.
    #[must_use]
    pub fn authenticate(&self, provided: &str) -> Option<Principal> {
        self.authenticate_detailed(provided).ok()
    }

    /// Authenticate a presented key at `now_secs`, rejecting revoked keys and
    /// keys whose grace period has elapsed.
    #[must_use]
    pub fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        self.authenticate_detailed_at(provided, now_secs).ok()
    }

    /// Authenticate a presented key, classifying failures by fixed reason.
    ///
    /// The classification only ever returns a fixed [`AuthFailureReason`]; the
    /// presented value is never stored or echoed in the reason.
    pub fn authenticate_detailed(
        &self,
        provided: &str,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        self.authenticate_detailed_at(provided, 0)
    }

    /// Authenticate a presented key at `now_secs`, classifying failures by
    /// fixed reason. Revoked and grace-expired keys both report
    /// [`AuthFailureReason::RevokedKey`].
    pub fn authenticate_detailed_at(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        let mut parts = provided.trim().splitn(3, '_');
        if parts.next() != Some(KEY_PREFIX) {
            return Err(AuthFailureReason::MalformedKey);
        }
        let id = parts
            .next()
            .filter(|id| !id.is_empty())
            .ok_or(AuthFailureReason::MalformedKey)?;
        let secret = parts
            .next()
            .filter(|secret| !secret.is_empty())
            .ok_or(AuthFailureReason::MalformedKey)?;
        let record = self.keys.get(id).ok_or(AuthFailureReason::UnknownKey)?;
        if record.revoked || record.is_expired_at(now_secs) {
            return Err(AuthFailureReason::RevokedKey);
        }
        if sha256_hex(secret.as_bytes()) != record.hash {
            return Err(AuthFailureReason::InvalidSecret);
        }
        Ok(Principal {
            key_id: record.id.clone(),
            role: record.role,
            scopes: record.scopes.clone(),
        })
    }
}

impl ApiKeyRecord {
    fn is_expired_at(&self, now_secs: u64) -> bool {
        self.expires_at
            .is_some_and(|expires_at| now_secs >= expires_at)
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

    fn rotate(
        &mut self,
        id: &str,
        grace_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<Option<(String, ApiKeyRecord)>> {
        ApiKeyStore::rotate(self, id, grace_secs, now_secs)
    }

    fn authenticate(&self, provided: &str) -> Option<Principal> {
        ApiKeyStore::authenticate(self, provided)
    }

    fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        ApiKeyStore::authenticate_at(self, provided, now_secs)
    }

    fn authenticate_detailed(
        &self,
        provided: &str,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        ApiKeyStore::authenticate_detailed(self, provided)
    }

    fn authenticate_detailed_at(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        ApiKeyStore::authenticate_detailed_at(self, provided, now_secs)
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
    fn detailed_authentication_classifies_failures_without_echoing_input() {
        let mut store = ApiKeyStore::new();
        let (plaintext, record) = store.generate(Role::Viewer, "x", None).unwrap();
        assert_eq!(
            store.authenticate_detailed("nope").unwrap_err(),
            AuthFailureReason::MalformedKey
        );
        assert_eq!(
            store
                .authenticate_detailed("sco_missing_supersecret")
                .unwrap_err(),
            AuthFailureReason::UnknownKey
        );
        let forged = format!("sco_{}_topsecretvalue", record.id);
        assert_eq!(
            store.authenticate_detailed(&forged).unwrap_err(),
            AuthFailureReason::InvalidSecret
        );
        assert!(store.revoke(&record.id));
        assert_eq!(
            store.authenticate_detailed(&plaintext).unwrap_err(),
            AuthFailureReason::RevokedKey
        );
        for reason in [
            AuthFailureReason::MalformedKey,
            AuthFailureReason::UnknownKey,
            AuthFailureReason::InvalidSecret,
            AuthFailureReason::RevokedKey,
        ] {
            let label = reason.as_str();
            assert!(!label.contains("supersecret"));
            assert!(!label.contains("topsecretvalue"));
            assert!(!label.contains(plaintext.as_str()));
        }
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

    #[test]
    fn rotate_without_grace_revokes_the_old_key_immediately() {
        let mut store = ApiKeyStore::new();
        let (old_plaintext, old_record) = store
            .generate(Role::Developer, "ci", Some(vec![Permission::RunAnalysis]))
            .unwrap();
        let (new_plaintext, new_record) = store
            .rotate(&old_record.id, None, 1_000)
            .unwrap()
            .expect("live key rotates");

        assert_ne!(old_plaintext, new_plaintext);
        assert_ne!(old_record.id, new_record.id);
        assert_eq!(new_record.role, Role::Developer);
        assert_eq!(new_record.scopes, Some(vec![Permission::RunAnalysis]));
        assert_eq!(new_record.label, "ci");
        assert_ne!(old_record.hash, new_record.hash);

        assert!(store.authenticate_at(&old_plaintext, 1_000).is_none());
        let principal = store.authenticate_at(&new_plaintext, 1_000).unwrap();
        assert_eq!(principal.key_id, new_record.id);
        assert_eq!(principal.role, Role::Developer);
        assert_eq!(principal.scopes, Some(vec![Permission::RunAnalysis]));
        assert!(store
            .list()
            .iter()
            .any(|record| record.id == old_record.id && record.revoked));
    }

    #[test]
    fn rotate_with_grace_keeps_the_old_key_until_expiry() {
        let mut store = ApiKeyStore::new();
        let (old_plaintext, old_record) = store.generate(Role::Admin, "ops", None).unwrap();
        let (new_plaintext, _) = store
            .rotate(&old_record.id, Some(60), 1_000)
            .unwrap()
            .expect("live key rotates");

        assert!(store.authenticate_at(&old_plaintext, 1_000).is_some());
        assert!(store.authenticate_at(&old_plaintext, 1_059).is_some());
        assert!(store.authenticate_at(&old_plaintext, 1_060).is_none());
        assert!(store.authenticate_at(&new_plaintext, 1_060).is_some());

        let old = store
            .list()
            .into_iter()
            .find(|record| record.id == old_record.id)
            .unwrap();
        assert!(!old.revoked);
        assert_eq!(old.expires_at, Some(1_060));
    }

    #[test]
    fn rotating_unknown_revoked_or_expired_keys_returns_none() {
        let mut store = ApiKeyStore::new();
        assert!(store.rotate("missing", None, 0).unwrap().is_none());

        let (old_plaintext, record) = store.generate(Role::Viewer, "x", None).unwrap();
        store.revoke(&record.id);
        assert!(store.rotate(&record.id, Some(30), 10).unwrap().is_none());
        assert!(store.authenticate_at(&old_plaintext, 10).is_none());

        let (grace_plaintext, grace_record) = store.generate(Role::Viewer, "y", None).unwrap();
        store
            .rotate(&grace_record.id, Some(10), 100)
            .unwrap()
            .expect("live key rotates");
        assert!(store.authenticate_at(&grace_plaintext, 109).is_some());
        assert!(store.rotate(&grace_record.id, None, 110).unwrap().is_none());
    }

    #[test]
    fn generated_secrets_are_never_reused() {
        let mut store = ApiKeyStore::new();
        let (first, first_record) = store.generate(Role::Viewer, "same", None).unwrap();
        let (second, second_record) = store.generate(Role::Viewer, "same", None).unwrap();
        let (third, _) = store
            .rotate(&second_record.id, None, 0)
            .unwrap()
            .expect("live key rotates");
        assert_ne!(first, second);
        assert_ne!(second, third);
        assert_ne!(first_record.id, second_record.id);
    }

    #[test]
    fn expiry_is_omitted_from_serialized_records_when_absent() {
        let mut store = ApiKeyStore::new();
        let (_, record) = store.generate(Role::Viewer, "x", None).unwrap();
        let json = serde_json::to_string(&record).unwrap();
        assert!(!json.contains("expires_at"));
    }
}
