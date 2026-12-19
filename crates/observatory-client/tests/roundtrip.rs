//! Round-trip tests against a local Observatory API instance on loopback.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use observatory_api::Api;
use observatory_client::{
    ApiErrorCode, ApiRole, Client, ClientError, CreateJobRequest, CreateKeyRequest,
    CreateWebhookRequest, EventsRequest, Policy, UpdateWebhookRequest, WebhookEvent,
};
use observatory_platform::{PlatformConfig, RateLimitConfig, Role};
use observatory_testutil::module_with_spec;
use observatory_testutil::spec::spec_function;
use stellar_xdr::ScSpecTypeDef;

fn start_api_with_role(limit: u32, role: Role) -> (SocketAddr, String) {
    let config = PlatformConfig {
        require_auth: true,
        rate_limit: RateLimitConfig {
            limit,
            window_secs: 60,
        },
        ..PlatformConfig::default()
    };
    let api = Api::new(config);
    let key = api
        .generate_key(role, "client-roundtrip")
        .expect("generate key");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local address");
    let api = Arc::new(api);
    std::thread::spawn(move || observatory_api::http::serve(listener, api));
    (addr, key)
}

fn start_api(limit: u32) -> (SocketAddr, String) {
    start_api_with_role(limit, Role::Developer)
}

fn client(addr: SocketAddr, key: &str) -> Client {
    Client::builder(format!("http://{addr}"))
        .api_key(key)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build client")
}

fn contract(names: &[&str]) -> Vec<u8> {
    let entries: Vec<_> = names
        .iter()
        .map(|name| spec_function(name, &[], Some(ScSpecTypeDef::Bool)))
        .collect();
    module_with_spec(&entries)
}

#[test]
fn round_trips_every_endpoint_against_a_local_instance() {
    let (addr, key) = start_api(100);
    let client = client(addr, &key);

    assert_eq!(client.health().unwrap().status, "ok");
    let readiness = client.readiness().unwrap();
    assert_eq!(readiness.status, "ready");
    assert!(readiness.auth_required);
    let version = client.version().unwrap();
    assert_eq!(version.api_version, "v1");
    assert_eq!(version.tool, observatory_core::TOOL_NAME);

    let wasm = contract(&["hello"]);
    let inspected = client.inspect(&wasm, false).unwrap();
    assert!(inspected.wasm.has_contract_spec);
    assert_eq!(inspected.wasm.artifact_sha256.len(), 64);
    assert!(inspected.interface.is_some());
    assert!(inspected.audit.is_none());

    assert!(client.inspect(&wasm, true).unwrap().audit.is_some());

    let spec = client.spec(&wasm).unwrap();
    assert_eq!(spec.spec.functions[0].name, "hello");
    assert_eq!(spec.summary.functions, 1);

    let old = contract(&["hello", "goodbye"]);
    let new = contract(&["hello"]);
    let diff = client.diff(&old, &new).unwrap();
    assert!(diff
        .changes
        .iter()
        .any(|change| change.path.contains("goodbye")));

    let assessment = client.compatibility(&old, &new, Policy::Strict).unwrap();
    assert!(assessment.reasons.iter().any(|reason| reason.breaking));

    let fingerprint = client.fingerprint(&wasm).unwrap();
    assert_eq!(fingerprint.artifact_sha256.len(), 64);
    assert!(fingerprint.interface_sha256.is_some());

    let audit = client.security(&wasm).unwrap();
    assert!(audit.findings.iter().all(|finding| !finding.id.is_empty()));
}

#[test]
fn maps_authentication_and_rate_limit_errors() {
    let (addr, key) = start_api(1);

    let unauthenticated = Client::new(format!("http://{addr}")).unwrap();
    let error = unauthenticated
        .inspect(&contract(&["hello"]), false)
        .unwrap_err();
    match error {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 401);
            assert_eq!(code, ApiErrorCode::Unauthorized);
        }
        other => panic!("expected a typed API error, got {other}"),
    }

    let client = client(addr, &key);
    assert_eq!(client.health().unwrap().status, "ok");
    let error = client.health().unwrap_err();
    match error {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 429);
            assert_eq!(code, ApiErrorCode::RateLimited);
        }
        other => panic!("expected a typed rate-limit error, got {other}"),
    }
}

#[test]
fn round_trips_events_and_jobs() {
    let (addr, key) = start_api(100);
    let client = client(addr, &key);

    let mut events_request = EventsRequest::new(serde_json::json!({
        "events": [{
            "contractId": "CABC",
            "ledger": 7,
            "txHash": "deadbeef",
            "type": "contract",
            "topics": [],
            "data": null
        }]
    }));
    events_request.limit = Some(10);
    let events = client.events(&events_request).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].contract_id.as_deref(), Some("CABC"));
    assert_eq!(events[0].ledger, Some(7));

    let mut job_request = CreateJobRequest::new("analysis");
    job_request.idempotency_key = Some("job-key-1".to_string());
    let job = client.create_job(&job_request).unwrap();
    assert_eq!(job.kind, "analysis");
    assert_eq!(job.idempotency_key.as_deref(), Some("job-key-1"));
    let repeated = client.create_job(&job_request).unwrap();
    assert_eq!(repeated.id, job.id);

    let fetched = client.get_job(&job.id).unwrap();
    assert_eq!(fetched.id, job.id);
    let page = client.list_jobs(Some(10), None).unwrap();
    assert!(page.items.iter().any(|item| item.id == job.id));

    let cancelled = client.cancel_job(&job.id).unwrap();
    assert_eq!(cancelled.id, job.id);
    assert!(cancelled.cancelled);
}

#[test]
fn round_trips_keys_and_audit_events() {
    let (addr, key) = start_api_with_role(100, Role::Admin);
    let client = client(addr, &key);

    let created = client
        .create_key(&CreateKeyRequest::new(ApiRole::Developer, "client-created"))
        .unwrap();
    assert!(created.plaintext.starts_with("sco_"));
    assert!(!format!("{created:?}").contains(&created.plaintext));
    assert!(!created.plaintext.is_empty());

    let keys = client.list_keys(Some(10), None).unwrap();
    assert!(keys
        .items
        .iter()
        .any(|record| record.id == created.id && !record.revoked));

    let revoked = client.revoke_key(&created.id).unwrap();
    assert_eq!(revoked.id, created.id);
    assert!(revoked.revoked);

    let audit = client.audit_events(Some(50), None).unwrap();
    assert!(audit.items.iter().any(|event| event.action == "key.create"));
}

#[test]
fn round_trips_webhooks() {
    let (addr, key) = start_api_with_role(100, Role::Admin);
    let client = client(addr, &key);

    let created = client
        .create_webhook(&CreateWebhookRequest {
            url: "https://example.com/hook".to_string(),
            events: vec![WebhookEvent::AnalysisCompleted],
        })
        .unwrap();
    assert!(!created.secret.is_empty());
    assert!(!format!("{created:?}").contains(&created.secret));

    let fetched = client.get_webhook(&created.id).unwrap();
    assert_eq!(fetched.id, created.id);
    assert_eq!(fetched.url, "https://example.com/hook");
    let listed = client.list_webhooks(Some(10), None).unwrap();
    assert!(listed.items.iter().any(|item| item.id == created.id));

    let updated = client
        .update_webhook(
            &created.id,
            &UpdateWebhookRequest {
                url: Some("https://example.com/hook2".to_string()),
                events: Some(vec![
                    WebhookEvent::AnalysisFailed,
                    WebhookEvent::DeploymentVerified,
                ]),
                active: Some(false),
            },
        )
        .unwrap();
    assert_eq!(updated.url, "https://example.com/hook2");
    assert!(!updated.active);

    let deleted = client.delete_webhook(&created.id).unwrap();
    assert_eq!(deleted.id, created.id);
    assert!(deleted.deleted);
    match client.get_webhook(&created.id).unwrap_err() {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 404);
            assert_eq!(code, ApiErrorCode::NotFound);
        }
        other => panic!("expected a typed not-found error, got {other}"),
    }
}

#[test]
fn new_endpoints_map_auth_forbidden_not_found_and_rate_limit_errors() {
    let unauthenticated = Client::new(format!(
        "http://{}",
        start_api_with_role(100, Role::Developer).0
    ))
    .unwrap();
    match unauthenticated.list_jobs(None, None).unwrap_err() {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 401);
            assert_eq!(code, ApiErrorCode::Unauthorized);
        }
        other => panic!("expected unauthorized, got {other}"),
    }

    let (addr, key) = start_api_with_role(100, Role::Developer);
    let developer = client(addr, &key);
    match developer
        .create_key(&CreateKeyRequest::new(ApiRole::Viewer, "denied"))
        .unwrap_err()
    {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 403);
            assert_eq!(code, ApiErrorCode::Forbidden);
        }
        other => panic!("expected forbidden, got {other}"),
    }

    let (addr, key) = start_api_with_role(1, Role::Developer);
    let limited = client(addr, &key);
    assert!(limited.list_jobs(None, None).is_ok());
    match limited.list_jobs(None, None).unwrap_err() {
        ClientError::Api { status, code, .. } => {
            assert_eq!(status, 429);
            assert_eq!(code, ApiErrorCode::RateLimited);
        }
        other => panic!("expected rate limited, got {other}"),
    }
}

#[test]
fn rejects_configuration_and_oversized_artifacts() {
    assert!(matches!(
        Client::new("not-a-url"),
        Err(ClientError::Config(_))
    ));
    let client = Client::new("http://127.0.0.1:1").unwrap();
    let oversized = vec![0u8; observatory_core::limits::MAX_WASM_BYTES + 1];
    assert!(matches!(
        client.fingerprint(&oversized),
        Err(ClientError::RequestTooLarge { .. })
    ));
}
