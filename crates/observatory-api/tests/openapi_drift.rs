use observatory_api::openapi::{
    assert_openapi_matches_routes, document, normalize_api_path, openapi_drift, path_param_names,
};
use observatory_api::ROUTES;
use serde_json::Value;

#[test]
fn documented_openapi_matches_declared_routes() {
    let document = document();
    assert_openapi_matches_routes(ROUTES, &document);
}

#[test]
fn missing_route_is_reported_with_method_and_path() {
    let document = document();
    let mut routes = ROUTES.to_vec();
    routes.push(("GET", "/api/v1/ghost"));

    let drift = openapi_drift(&routes, &document);
    let report = drift.to_string();
    assert!(
        report.contains("missing OpenAPI operation for route GET /api/v1/ghost"),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn route_removed_from_document_is_reported() {
    let mut document = document();
    document["paths"]
        .as_object_mut()
        .unwrap()
        .remove("/api/v1/version");

    let drift = openapi_drift(ROUTES, &document);
    let report = drift.to_string();
    assert!(
        report.contains("missing OpenAPI operation for route GET /api/v1/version"),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn extra_documented_operation_is_reported() {
    let mut document = document();
    document["paths"]["/api/v1/ghost"] = serde_json::json!({
        "get": { "responses": { "200": { "description": "Success" } } }
    });

    let drift = openapi_drift(ROUTES, &document);
    let report = drift.to_string();
    assert!(
        report.contains(
            "extra OpenAPI operation documented but absent from ROUTES: GET /api/v1/ghost"
        ),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn wrong_method_is_reported_on_both_sides() {
    let mut document = document();
    let health = document["paths"]["/api/v1/health"].as_object_mut().unwrap();
    let get = health.remove("get").unwrap();
    health.insert("post".to_string(), get);

    let drift = openapi_drift(ROUTES, &document);
    let report = drift.to_string();
    assert!(
        report.contains("missing OpenAPI operation for route GET /api/v1/health"),
        "unexpected drift report:\n{report}"
    );
    assert!(
        report.contains(
            "extra OpenAPI operation documented but absent from ROUTES: POST /api/v1/health"
        ),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn mismatched_path_parameter_name_is_reported() {
    let mut document = document();
    let paths = document["paths"].as_object_mut().unwrap();
    let mut item = paths.remove("/api/v1/keys/{id}").unwrap();
    let delete = item["delete"].as_object_mut().unwrap();
    delete["parameters"][0]["name"] = serde_json::json!("key");
    paths.insert("/api/v1/keys/{key}".to_string(), item);

    let drift = openapi_drift(ROUTES, &document);
    let report = drift.to_string();
    assert!(
        report.contains("path parameter name mismatch for DELETE"),
        "unexpected drift report:\n{report}"
    );
    assert!(
        report.contains("{id}") && report.contains("{key}"),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn template_parameter_without_declaration_is_reported() {
    let mut document = document();
    document["paths"]["/api/v1/keys/{id}"]["delete"]
        .as_object_mut()
        .unwrap()
        .remove("parameters");

    let drift = openapi_drift(ROUTES, &document);
    let report = drift.to_string();
    assert!(
        report.contains(
            "OpenAPI operation DELETE /api/v1/keys/{id} declares path template parameter {id} but has no matching `in: path` parameter"
        ),
        "unexpected drift report:\n{report}"
    );
}

#[test]
fn normalization_handles_prefixes_and_parameter_placeholders() {
    assert_eq!(normalize_api_path("/health"), "/api/v1/health");
    assert_eq!(normalize_api_path("health/"), "/api/v1/health");
    assert_eq!(normalize_api_path("/api/v1/health/"), "/api/v1/health");
    assert_eq!(normalize_api_path("/api/v1/keys/:id"), "/api/v1/keys/{id}");
    assert_eq!(normalize_api_path("/api/v1/keys/<id>"), "/api/v1/keys/{id}");
    assert_eq!(normalize_api_path("/keys/{ key }"), "/api/v1/keys/{key}");
    assert_eq!(path_param_names("/api/v1/webhooks/{id}"), vec!["id"]);

    let document = serde_json::json!({
        "paths": {
            "/api/v1/health": {
                "get": { "responses": { "200": { "description": "Success" } } }
            }
        }
    });
    let drift = openapi_drift(&[("get", "/health/")], &document);
    assert!(drift.is_empty(), "unexpected drift:\n{drift}");
}

#[test]
fn document_without_paths_object_is_reported() {
    let drift = openapi_drift(ROUTES, &Value::Null);
    assert!(drift
        .to_string()
        .contains("OpenAPI document is missing its `paths` object"));
}
