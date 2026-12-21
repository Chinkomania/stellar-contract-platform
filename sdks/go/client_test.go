package observatory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func writeEnvelope(t *testing.T, w http.ResponseWriter, kind string, data any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	payload, err := json.Marshal(map[string]any{
		"schema_version": "1.0",
		"kind":           kind,
		"tool":           "stellar-contract-platform",
		"version":        "0.1.0",
		"data":           data,
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	_, _ = w.Write(payload)
}

func newTestClient(t *testing.T, server *httptest.Server, apiKey string) *Client {
	t.Helper()
	client, err := NewClient(Options{
		BaseURL: server.URL,
		APIKey:  apiKey,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestHealthSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Fatalf("Accept = %q", got)
		}
		if got := r.Header.Get("X-API-Key"); got != "sco_id_secret" {
			t.Fatalf("X-API-Key = %q", got)
		}
		writeEnvelope(t, w, "health", map[string]any{"status": "ok"})
	}))
	defer server.Close()

	client := newTestClient(t, server, "sco_id_secret")
	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.Status != "ok" {
		t.Fatalf("status = %q", health.Status)
	}
}

func TestCoreEndpointsDecodeTypedResponses(t *testing.T) {
	wasm := []byte{0x00, 0x61, 0x73, 0x6d}
	encoded := base64.StdEncoding.EncodeToString(wasm)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("missing content type on %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request body: %v", err)
		}
		switch r.URL.Path {
		case "/api/v1/contracts/inspect":
			if body["wasm_base64"] != encoded || body["security"] != true {
				t.Fatalf("unexpected inspect body: %v", body)
			}
			writeEnvelope(t, w, "inspect", map[string]any{
				"wasm": map[string]any{
					"artifact_sha256": "abc",
					"memories": []map[string]any{{
						"initial_pages": 1,
						"maximum_pages": 2,
						"shared":        false,
						"memory64":      false,
					}},
				},
				"interface": nil,
				"audit": map[string]any{
					"status":   "WARN",
					"findings": []map[string]any{},
				},
			})
		case "/api/v1/contracts/diff":
			if body["old_wasm_base64"] != encoded || body["new_wasm_base64"] != encoded {
				t.Fatalf("unexpected diff body: %v", body)
			}
			writeEnvelope(t, w, "diff", map[string]any{
				"changes": []map[string]any{{
					"kind":     "function_added",
					"severity": "non_breaking",
					"path":     "function::f",
					"detail":   "function `f` was added",
					"old":      nil,
					"new":      "f() -> ()",
				}},
				"summary": map[string]any{
					"total": 1, "breaking": 0, "non_breaking": 1, "informational": 0,
					"by_kind": map[string]any{"function_added": 1},
				},
			})
		case "/api/v1/contracts/compatibility":
			if body["policy"] != "additive" {
				t.Fatalf("policy = %v", body["policy"])
			}
			writeEnvelope(t, w, "compat", map[string]any{
				"status": "compatible",
				"policy": map[string]any{"rules": map[string]any{
					"function_added":   "note",
					"function_removed": "breaking",
				}},
				"reasons": []map[string]any{},
				"diff": map[string]any{
					"changes": []map[string]any{},
					"summary": map[string]any{"total": 0},
				},
			})
		case "/api/v1/contracts/fingerprint":
			if body["wasm_base64"] != encoded {
				t.Fatalf("unexpected fingerprint body: %v", body)
			}
			writeEnvelope(t, w, "fingerprint", map[string]any{
				"artifact_sha256":  "deadbeef",
				"interface_sha256": nil,
			})
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	ctx := context.Background()

	inspect, err := client.Inspect(ctx, wasm, true)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if inspect.Wasm.ArtifactSHA256 != "abc" || len(inspect.Wasm.Memories) != 1 {
		t.Fatalf("unexpected inspect response: %+v", inspect)
	}
	if inspect.Wasm.Memories[0].MaximumPages == nil || *inspect.Wasm.Memories[0].MaximumPages != 2 {
		t.Fatalf("unexpected memory: %+v", inspect.Wasm.Memories[0])
	}
	if inspect.Audit == nil || inspect.Audit.Status != "WARN" {
		t.Fatalf("unexpected audit: %+v", inspect.Audit)
	}

	diff, err := client.Diff(ctx, wasm, wasm)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.Changes) != 1 || diff.Changes[0].Kind != "function_added" || diff.Summary.Total != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}

	assessment, err := client.Compatibility(ctx, wasm, wasm, PolicyAdditive)
	if err != nil {
		t.Fatalf("Compatibility: %v", err)
	}
	if assessment.Status != "compatible" ||
		assessment.Policy.Rules.FunctionRemoved != ChangeActionBreaking {
		t.Fatalf("unexpected assessment: %+v", assessment)
	}

	fingerprint, err := client.Fingerprint(ctx, wasm)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	if fingerprint.ArtifactSHA256 != "deadbeef" || fingerprint.InterfaceSHA256 != nil {
		t.Fatalf("unexpected fingerprint: %+v", fingerprint)
	}
}

func TestAPIErrorCarriesCodeStatusAndMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{
			"schema_version": "1.0",
			"kind": "error",
			"code": "forbidden",
			"message": "key lacks the required permission"
		}`))
	}))
	defer server.Close()

	client := newTestClient(t, server, "sco_id_secret")
	_, err := client.Health(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", apiErr.StatusCode)
	}
	if apiErr.Code != "forbidden" {
		t.Fatalf("code = %q", apiErr.Code)
	}
	if apiErr.Message != "key lacks the required permission" {
		t.Fatalf("message = %q", apiErr.Message)
	}
	if !IsAPIError(err) {
		t.Fatal("IsAPIError = false")
	}
}

func TestNonJSONErrorPreservesStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream failed"))
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.StatusCode != http.StatusBadGateway || apiErr.Code != "unknown" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if !strings.Contains(apiErr.Message, "upstream failed") {
		t.Fatalf("message = %q", apiErr.Message)
	}
}

func TestContextCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Health(ctx)
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request never reached server")
	}
	cancel()
	err := <-errCh
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestMalformedJSONReturnsDecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var decodeErr *DecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("expected *DecodeError, got %T: %v", err, err)
	}
	if !IsDecodeError(err) {
		t.Fatal("IsDecodeError = false")
	}
}

func TestUnexpectedEnvelopeKindReturnsDecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(t, w, "version", map[string]any{"status": "ok"})
	}))
	defer server.Close()

	client := newTestClient(t, server, "")
	_, err := client.Health(context.Background())
	var decodeErr *DecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("expected *DecodeError, got %T: %v", err, err)
	}
}

func TestOversizedResponseIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(t, w, "health", map[string]any{
			"status": strings.Repeat("ok", 128),
		})
	}))
	defer server.Close()

	client, err := NewClient(Options{
		BaseURL:          server.URL,
		MaxResponseBytes: 32,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.Health(context.Background())
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("expected *ResponseTooLargeError, got %T: %v", err, err)
	}
	if tooLarge.Limit != 32 {
		t.Fatalf("limit = %d", tooLarge.Limit)
	}
	if !IsResponseTooLarge(err) {
		t.Fatal("IsResponseTooLarge = false")
	}
}

func TestInvalidOptionsAreRejected(t *testing.T) {
	cases := []Options{
		{},
		{BaseURL: "ftp://example.com"},
		{BaseURL: "http://example.com", Timeout: -time.Second},
		{BaseURL: "http://example.com", MaxResponseBytes: -1},
	}
	for _, options := range cases {
		if _, err := NewClient(options); err == nil {
			t.Fatalf("expected error for options %+v", options)
		}
	}
}
