//! Persistent API-key storage.
//!
//! The in-memory [`KeyStore`] is the default for tests.
//! [`FileKeyStore`] adds durability without changing the authentication model:
//! it stores only the id, hash, role, label, and revocation state. The plaintext
//! key is returned once at creation and is never written to disk.
//!
//! The file is JSON with an explicit version. Writes go to a temporary file and
//! are renamed into place, so a crash cannot leave a half-written store.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use observatory_core::{ObservatoryError, Result};
use serde::{Deserialize, Serialize};

use crate::auth::{
    current_unix_secs, ApiKeyRecord, ApiKeyStore, AuthenticationFailure, KeyStore, Principal,
    LAST_USED_PERSIST_INTERVAL_SECS,
};
use crate::rbac::{Permission, Role};
use crate::security_events::AuthFailureReason;

/// On-disk format version.
pub const STORE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct PersistedStore {
    version: u32,
    keys: Vec<PersistedKey>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedKey {
    id: String,
    hash: String,
    role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<Permission>>,
    label: String,
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

impl From<ApiKeyRecord> for PersistedKey {
    fn from(record: ApiKeyRecord) -> Self {
        PersistedKey {
            id: record.id,
            hash: record.hash,
            role: record.role,
            scopes: record.scopes,
            label: record.label,
            revoked: record.revoked,
            last_used_at: record.last_used_at,
            expires_at: record.expires_at,
        }
    }
}

impl From<PersistedKey> for ApiKeyRecord {
    fn from(key: PersistedKey) -> Self {
        ApiKeyRecord {
            id: key.id,
            hash: key.hash,
            role: key.role,
            scopes: key.scopes,
            label: key.label,
            revoked: key.revoked,
            last_used_at: key.last_used_at,
            expires_at: key.expires_at,
        }
    }
}

/// A file-backed API-key store.
///
/// The default backend for tests stays in memory. Use this backend when keys
/// must survive a process restart.
#[derive(Debug)]
pub struct FileKeyStore {
    path: PathBuf,
    inner: ApiKeyStore,
    last_used_persisted_at: Mutex<Option<u64>>,
}

static PERSIST_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FileKeyStore {
    /// Open (or create) a store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let inner = if path.exists() {
            let text = fs::read_to_string(&path).map_err(|error| {
                ObservatoryError::internal(format!(
                    "cannot read key store {}: {error}",
                    path.display()
                ))
            })?;
            let persisted: PersistedStore = serde_json::from_str(&text).map_err(|error| {
                ObservatoryError::invalid(format!("invalid key store {}: {error}", path.display()))
            })?;
            if persisted.version != STORE_VERSION {
                return Err(ObservatoryError::invalid(format!(
                    "unsupported key store version {} (expected {STORE_VERSION})",
                    persisted.version
                )));
            }
            let mut store = ApiKeyStore::new();
            for key in persisted.keys {
                store.insert_record(key.into());
            }
            store
        } else {
            ApiKeyStore::new()
        };
        Ok(FileKeyStore {
            path,
            inner,
            last_used_persisted_at: Mutex::new(None),
        })
    }

    /// The backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist_last_used_if_due(&self, now_secs: u64) {
        let mut last_persisted = self
            .last_used_persisted_at
            .lock()
            .expect("last-used persistence clock poisoned");
        let due = last_persisted.is_none_or(|previous| {
            now_secs < previous
                || now_secs.saturating_sub(previous) >= LAST_USED_PERSIST_INTERVAL_SECS
        });
        if !due {
            return;
        }
        *last_persisted = Some(now_secs);
        drop(last_persisted);
        let _ = self.persist();
    }

    fn persist(&self) -> Result<()> {
        let document = PersistedStore {
            version: STORE_VERSION,
            keys: self
                .inner
                .list()
                .into_iter()
                .map(PersistedKey::from)
                .collect(),
        };
        let text = serde_json::to_string_pretty(&document).map_err(|error| {
            ObservatoryError::internal(format!("cannot encode key store: {error}"))
        })?;
        persist_private_file(&self.path, &text, "key store")
    }
}

/// Atomically replace `path` with `text`, creating parent directories.
///
/// The temporary file is created with owner-only permissions on Unix before it
/// is renamed into place, so stores holding secrets are not world-readable.
pub(crate) fn persist_private_file(path: &Path, text: &str, kind: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                ObservatoryError::internal(format!(
                    "cannot create {kind} directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        PERSIST_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| {
                ObservatoryError::internal(format!(
                    "cannot write {kind} {}: {error}",
                    temporary.display()
                ))
            })?;
        file.write_all(text.as_bytes()).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            ObservatoryError::internal(format!(
                "cannot write {kind} {}: {error}",
                temporary.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    fs::write(&temporary, text).map_err(|error| {
        ObservatoryError::internal(format!(
            "cannot write {kind} {}: {error}",
            temporary.display()
        ))
    })?;
    fs::rename(&temporary, path).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        ObservatoryError::internal(format!("cannot replace {kind} {}: {error}", path.display()))
    })
}

impl KeyStore for FileKeyStore {
    fn generate(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
    ) -> Result<(String, ApiKeyRecord)> {
        self.generate_with_expiry(role, label, scopes, None)
    }

    fn generate_with_expiry(
        &mut self,
        role: Role,
        label: &str,
        scopes: Option<Vec<Permission>>,
        expires_at: Option<u64>,
    ) -> Result<(String, ApiKeyRecord)> {
        let result = self
            .inner
            .generate_with_expiry(role, label, scopes, expires_at)?;
        self.persist()?;
        Ok(result)
    }

    fn insert_hashed(&mut self, id: &str, hash: &str, role: Role, label: &str) -> ApiKeyRecord {
        let record = self.inner.insert_hashed(id, hash, role, label);
        let _ = self.persist();
        record
    }

    fn insert_plaintext(
        &mut self,
        plaintext: &str,
        role: Role,
        label: &str,
    ) -> Result<ApiKeyRecord> {
        let record = self.inner.insert_plaintext(plaintext, role, label)?;
        self.persist()?;
        Ok(record)
    }

    fn revoke(&mut self, id: &str) -> bool {
        let revoked = self.inner.revoke(id);
        if revoked {
            let _ = self.persist();
        }
        revoked
    }

    fn set_role(&mut self, id: &str, role: Role) -> bool {
        let changed = self.inner.set_role(id, role);
        if changed {
            let _ = self.persist();
        }
        changed
    }

    fn rotate(
        &mut self,
        id: &str,
        grace_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<Option<(String, ApiKeyRecord)>> {
        let result = self.inner.rotate(id, grace_secs, now_secs)?;
        if result.is_some() {
            self.persist()?;
        }
        Ok(result)
    }

    fn authenticate(&self, provided: &str) -> Option<Principal> {
        let now_secs = current_unix_secs();
        let principal = self.inner.authenticate_at(provided, now_secs)?;
        self.persist_last_used_if_due(now_secs);
        Some(principal)
    }

    fn authenticate_at(&self, provided: &str, now_secs: u64) -> Option<Principal> {
        let principal = self.inner.authenticate_at(provided, now_secs)?;
        self.persist_last_used_if_due(now_secs);
        Some(principal)
    }

    fn authenticate_check(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthenticationFailure> {
        let principal = self.inner.authenticate_check(provided, now_secs)?;
        self.persist_last_used_if_due(now_secs);
        Ok(principal)
    }

    fn authenticate_detailed(
        &self,
        provided: &str,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        let now_secs = current_unix_secs();
        let principal = self.inner.authenticate_detailed_at(provided, now_secs)?;
        self.persist_last_used_if_due(now_secs);
        Ok(principal)
    }

    fn authenticate_detailed_at(
        &self,
        provided: &str,
        now_secs: u64,
    ) -> std::result::Result<Principal, AuthFailureReason> {
        let principal = self.inner.authenticate_detailed_at(provided, now_secs)?;
        self.persist_last_used_if_due(now_secs);
        Ok(principal)
    }

    fn list(&self) -> Vec<ApiKeyRecord> {
        self.inner.list()
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_path() -> PathBuf {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "observatory-keys-{}-{unique}/keys.json",
            std::process::id()
        ))
    }

    #[test]
    fn keys_survive_a_reopen_without_storing_plaintext() {
        let path = temp_path();
        let (plaintext, record) = {
            let mut store = FileKeyStore::open(&path).unwrap();
            let (plaintext, record) = store.generate(Role::Admin, "ops", None).unwrap();
            store.insert_hashed("fixture", "deadbeef", Role::Viewer, "fixture");
            (plaintext, record)
        };

        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&plaintext),
            "plaintext must never be persisted"
        );
        assert!(text.contains(&record.hash), "the hash is persisted");

        let reopened = FileKeyStore::open(&path).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened.authenticate(&plaintext).unwrap().role, Role::Admin);
        let metadata = reopened.list();
        let serialized = serde_json::to_string(&metadata).unwrap();
        assert!(!serialized.contains("deadbeef"));
        assert!(!serialized.contains(&record.hash));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn revoked_keys_stay_revoked_after_a_reopen() {
        let path = temp_path();
        let (plaintext, id) = {
            let mut store = FileKeyStore::open(&path).unwrap();
            let (plaintext, record) = store.generate(Role::Developer, "ci", None).unwrap();
            assert!(store.revoke(&record.id));
            (plaintext, record.id)
        };

        let reopened = FileKeyStore::open(&path).unwrap();
        assert!(reopened.authenticate(&plaintext).is_none());
        assert!(reopened
            .list()
            .iter()
            .any(|key| key.id == id && key.revoked));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn scopes_survive_a_reopen() {
        let path = temp_path();
        let (plaintext, record) = {
            let mut store = FileKeyStore::open(&path).unwrap();
            store
                .generate(
                    Role::Developer,
                    "scoped",
                    Some(vec![crate::rbac::Permission::ReadVersion]),
                )
                .unwrap()
        };
        let reopened = FileKeyStore::open(&path).unwrap();
        let principal = reopened.authenticate(&plaintext).unwrap();
        assert_eq!(
            principal.scopes,
            Some(vec![crate::rbac::Permission::ReadVersion])
        );
        assert!(reopened
            .list()
            .iter()
            .any(|key| key.id == record.id && key.scopes.is_some()));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rotation_and_grace_survive_a_reopen() {
        let path = temp_path();
        let (old_plaintext, new_plaintext, old_id, new_id) = {
            let mut store = FileKeyStore::open(&path).unwrap();
            let (old_plaintext, old_record) = store.generate(Role::Admin, "ops", None).unwrap();
            let (new_plaintext, new_record) = store
                .rotate(&old_record.id, Some(120), 1_000)
                .unwrap()
                .expect("live key rotates");
            (old_plaintext, new_plaintext, old_record.id, new_record.id)
        };

        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&old_plaintext));
        assert!(!text.contains(&new_plaintext));
        assert!(text.contains("\"expires_at\": 1120"));

        let reopened = FileKeyStore::open(&path).unwrap();
        let old = reopened
            .list()
            .into_iter()
            .find(|record| record.id == old_id)
            .unwrap();
        assert_eq!(old.expires_at, Some(1_120));
        assert!(!old.revoked);
        assert!(reopened.authenticate_at(&old_plaintext, 1_119).is_some());
        assert!(reopened.authenticate_at(&old_plaintext, 1_120).is_none());
        let principal = reopened.authenticate_at(&new_plaintext, 1_120).unwrap();
        assert_eq!(principal.key_id, new_id);
        assert_eq!(principal.role, Role::Admin);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rotation_without_grace_persists_old_key_revocation() {
        let path = temp_path();
        let (old_plaintext, new_plaintext) = {
            let mut store = FileKeyStore::open(&path).unwrap();
            let (old_plaintext, old_record) = store.generate(Role::Developer, "ci", None).unwrap();
            let (new_plaintext, _) = store
                .rotate(&old_record.id, None, 100)
                .unwrap()
                .expect("live key rotates");
            assert!(store.authenticate(&old_plaintext).is_none());
            (old_plaintext, new_plaintext)
        };

        let reopened = FileKeyStore::open(&path).unwrap();
        assert!(reopened.authenticate(&old_plaintext).is_none());
        assert!(reopened.authenticate(&new_plaintext).is_some());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn loads_legacy_records_without_expires_at() {
        let path = temp_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let secret = "legacysecret";
        let hash = observatory_core::hash::sha256_hex(secret.as_bytes());
        let document = serde_json::json!({
            "version": STORE_VERSION,
            "keys": [{
                "id": "legacy",
                "hash": hash,
                "role": "viewer",
                "label": "legacy",
                "revoked": false
            }]
        });
        fs::write(&path, document.to_string()).unwrap();

        let store = FileKeyStore::open(&path).unwrap();
        let principal = store.authenticate("sco_legacy_legacysecret").unwrap();
        assert_eq!(principal.key_id, "legacy");
        assert!(store.list()[0].expires_at.is_none());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_an_unknown_store_version() {
        let path = temp_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, r#"{"version":99,"keys":[]}"#).unwrap();
        let error = FileKeyStore::open(&path).unwrap_err();
        assert!(error.to_string().contains("unsupported key store version"));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
