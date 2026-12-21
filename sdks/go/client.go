// Package observatory is a small, standard-library-only client for the
// Stellar Contract Observatory REST API.
package observatory

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTimeout is the default per-request timeout.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxResponseBytes is the default cap on a response body (8 MiB).
	DefaultMaxResponseBytes int64 = 8 * 1024 * 1024
)

// Policy selects the compatibility rules used by Compatibility.
type Policy string

const (
	// PolicyStrict is the default strict compatibility policy.
	PolicyStrict Policy = "strict"
	// PolicyLenient treats every change as a non-breaking note.
	PolicyLenient Policy = "lenient"
	// PolicyAdditive accepts additions and treats removals/modifications as breaking.
	PolicyAdditive Policy = "additive"
)

// Options configures a Client.
type Options struct {
	// BaseURL is the API root, for example "http://127.0.0.1:8080".
	BaseURL string
	// APIKey is sent as the X-API-Key header when non-empty.
	APIKey string
	// Timeout bounds each request; zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxResponseBytes bounds each response body; zero uses DefaultMaxResponseBytes.
	MaxResponseBytes int64
}

// Client calls the Observatory REST API.
type Client struct {
	baseURL          string
	apiKey           string
	maxResponseBytes int64
	httpClient       *http.Client
}

// ConfigError reports an invalid client configuration.
type ConfigError struct {
	Message string
}

func (e *ConfigError) Error() string {
	return e.Message
}

// DecodeError reports a response that was not the expected JSON envelope.
type DecodeError struct {
	Message string
}

func (e *DecodeError) Error() string {
	return e.Message
}

// ResponseTooLargeError reports a response body larger than MaxResponseBytes.
type ResponseTooLargeError struct {
	Limit int64
}

func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("observatory: response exceeds %d byte limit", e.Limit)
}

// APIError is a non-2xx response carrying the API's stable error code.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RPCKind    string
	RPCCode    *int64
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("observatory: API error (status %d, code %s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf(
		"observatory: API error (status %d, code %s): %s",
		e.StatusCode,
		e.Code,
		e.Message,
	)
}

// NewClient validates options and returns a Client.
func NewClient(options Options) (*Client, error) {
	baseURL := strings.TrimRight(options.BaseURL, "/")
	if baseURL == "" {
		return nil, &ConfigError{Message: "base URL is required"}
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, &ConfigError{Message: "base URL must start with http:// or https://"}
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return nil, &ConfigError{Message: "timeout must be greater than zero"}
	}
	maxBytes := options.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	if maxBytes < 0 {
		return nil, &ConfigError{Message: "max response bytes must be greater than zero"}
	}
	return &Client{
		baseURL:          baseURL,
		apiKey:           options.APIKey,
		maxResponseBytes: maxBytes,
		httpClient:       &http.Client{Timeout: timeout},
	}, nil
}

// BaseURL returns the configured base URL without a trailing slash.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var result Health
	err := c.request(ctx, http.MethodGet, "/api/v1/health", "health", nil, &result)
	return result, err
}

// Readiness calls GET /api/v1/readiness.
func (c *Client) Readiness(ctx context.Context) (Readiness, error) {
	var result Readiness
	err := c.request(ctx, http.MethodGet, "/api/v1/readiness", "readiness", nil, &result)
	return result, err
}

// Version calls GET /api/v1/version.
func (c *Client) Version(ctx context.Context) (VersionInfo, error) {
	var result VersionInfo
	err := c.request(ctx, http.MethodGet, "/api/v1/version", "version", nil, &result)
	return result, err
}

// Inspect calls POST /api/v1/contracts/inspect.
func (c *Client) Inspect(ctx context.Context, wasm []byte, security bool) (InspectResponse, error) {
	var result InspectResponse
	body := inspectRequest{
		WasmBase64: encodeWasm(wasm),
		Security:   security,
	}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/inspect", "inspect", body, &result)
	return result, err
}

// Spec calls POST /api/v1/contracts/spec.
func (c *Client) Spec(ctx context.Context, wasm []byte) (SpecResponse, error) {
	var result SpecResponse
	body := wasmRequest{WasmBase64: encodeWasm(wasm)}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/spec", "spec", body, &result)
	return result, err
}

// Diff calls POST /api/v1/contracts/diff.
func (c *Client) Diff(ctx context.Context, oldWasm, newWasm []byte) (InterfaceDiff, error) {
	var result InterfaceDiff
	body := diffRequest{
		OldWasmBase64: encodeWasm(oldWasm),
		NewWasmBase64: encodeWasm(newWasm),
	}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/diff", "diff", body, &result)
	return result, err
}

// Compatibility calls POST /api/v1/contracts/compatibility.
func (c *Client) Compatibility(ctx context.Context, oldWasm, newWasm []byte, policy Policy) (CompatibilityAssessment, error) {
	if policy == "" {
		policy = PolicyStrict
	}
	var result CompatibilityAssessment
	body := compatibilityRequest{
		OldWasmBase64: encodeWasm(oldWasm),
		NewWasmBase64: encodeWasm(newWasm),
		Policy:        string(policy),
	}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/compatibility", "compat", body, &result)
	return result, err
}

// Fingerprint calls POST /api/v1/contracts/fingerprint.
func (c *Client) Fingerprint(ctx context.Context, wasm []byte) (FingerprintResponse, error) {
	var result FingerprintResponse
	body := wasmRequest{WasmBase64: encodeWasm(wasm)}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/fingerprint", "fingerprint", body, &result)
	return result, err
}

// Security calls POST /api/v1/contracts/security.
func (c *Client) Security(ctx context.Context, wasm []byte) (AuditReport, error) {
	var result AuditReport
	body := wasmRequest{WasmBase64: encodeWasm(wasm)}
	err := c.request(ctx, http.MethodPost, "/api/v1/contracts/security", "security", body, &result)
	return result, err
}

func (c *Client) request(ctx context.Context, method, path, expectedKind string, body any, target any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return &DecodeError{Message: fmt.Sprintf("encode request: %v", err)}
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("observatory: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("observatory: read response: %w", err)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return &ResponseTooLargeError{Limit: c.maxResponseBytes}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp.StatusCode, raw)
	}

	var envelope struct {
		Kind string          `json:"kind"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return &DecodeError{Message: fmt.Sprintf("invalid JSON response: %v", err)}
	}
	if envelope.Kind != expectedKind {
		return &DecodeError{
			Message: fmt.Sprintf("expected kind %q, got %q", expectedKind, envelope.Kind),
		}
	}
	if len(envelope.Data) == 0 {
		return &DecodeError{Message: "response envelope has no data"}
	}
	if err := json.Unmarshal(envelope.Data, target); err != nil {
		return &DecodeError{Message: fmt.Sprintf("decode response data: %v", err)}
	}
	return nil
}

func decodeAPIError(status int, raw []byte) error {
	var report struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		RPCKind string `json:"rpc_kind"`
		RPCCode *int64 `json:"rpc_code"`
	}
	if err := json.Unmarshal(raw, &report); err != nil || report.Code == "" || report.Message == "" {
		return &APIError{StatusCode: status, Code: "unknown", Message: string(raw)}
	}
	return &APIError{
		StatusCode: status,
		Code:       report.Code,
		Message:    report.Message,
		RPCKind:    report.RPCKind,
		RPCCode:    report.RPCCode,
	}
}

func encodeWasm(wasm []byte) string {
	return base64.StdEncoding.EncodeToString(wasm)
}

// IsAPIError reports whether err is a typed API error.
func IsAPIError(err error) bool {
	var target *APIError
	return errors.As(err, &target)
}

// IsResponseTooLarge reports whether err is a bounded-response failure.
func IsResponseTooLarge(err error) bool {
	var target *ResponseTooLargeError
	return errors.As(err, &target)
}

// IsDecodeError reports whether err is a malformed-response failure.
func IsDecodeError(err error) bool {
	var target *DecodeError
	return errors.As(err, &target)
}

type wasmRequest struct {
	WasmBase64 string `json:"wasm_base64"`
}

type inspectRequest struct {
	WasmBase64 string `json:"wasm_base64"`
	Security   bool   `json:"security"`
}

type diffRequest struct {
	OldWasmBase64 string `json:"old_wasm_base64"`
	NewWasmBase64 string `json:"new_wasm_base64"`
}

type compatibilityRequest struct {
	OldWasmBase64 string `json:"old_wasm_base64"`
	NewWasmBase64 string `json:"new_wasm_base64"`
	Policy        string `json:"policy"`
}

// Health is the health probe response.
type Health struct {
	Status string `json:"status"`
}

// Readiness is the readiness probe response.
type Readiness struct {
	Status       string `json:"status"`
	AuthRequired bool   `json:"auth_required"`
}

// VersionInfo is the version response.
type VersionInfo struct {
	Tool          string `json:"tool"`
	Version       string `json:"version"`
	SchemaVersion string `json:"schema_version"`
	APIVersion    string `json:"api_version"`
}

// MemoryInfo describes one declared linear memory.
type MemoryInfo struct {
	InitialPages uint64  `json:"initial_pages"`
	MaximumPages *uint64 `json:"maximum_pages"`
	Shared       bool    `json:"shared"`
	Memory64     bool    `json:"memory64"`
}

// WasmReport is the structured artifact inspection report.
type WasmReport struct {
	SizeBytes         int          `json:"size_bytes"`
	Version           uint32       `json:"version"`
	ArtifactSHA256    string       `json:"artifact_sha256"`
	TypeCount         int          `json:"type_count"`
	FunctionCount     int          `json:"function_count"`
	TableCount        int          `json:"table_count"`
	GlobalCount       int          `json:"global_count"`
	Memories          []MemoryInfo `json:"memories"`
	CodeSectionBytes  int          `json:"code_section_bytes"`
	HasContractSpec   bool         `json:"has_contract_spec"`
	ContractSpecBytes *int         `json:"contract_spec_bytes"`
	Truncated         bool         `json:"truncated"`
}

// Finding is one audit finding.
type Finding struct {
	ID           string  `json:"id"`
	Severity     string  `json:"severity"`
	Message      string  `json:"message"`
	Path         *string `json:"path"`
	Experimental bool    `json:"experimental"`
}

// AuditReport is the security heuristic report.
type AuditReport struct {
	Status     string    `json:"status"`
	Findings   []Finding `json:"findings"`
	Suppressed int       `json:"suppressed,omitempty"`
}

// InspectResponse is the inspection endpoint response.
type InspectResponse struct {
	Wasm      WasmReport      `json:"wasm"`
	Interface json.RawMessage `json:"interface"`
	Audit     *AuditReport    `json:"audit"`
}

// SpecResponse is the specification endpoint response.
type SpecResponse struct {
	Spec    json.RawMessage `json:"spec"`
	Summary json.RawMessage `json:"summary"`
}

// Change is one interface diff entry.
type Change struct {
	Kind     string  `json:"kind"`
	Severity string  `json:"severity"`
	Path     string  `json:"path"`
	Detail   string  `json:"detail"`
	Old      *string `json:"old"`
	New      *string `json:"new"`
}

// DiffSummary counts diff changes.
type DiffSummary struct {
	Total         int            `json:"total"`
	Breaking      int            `json:"breaking"`
	NonBreaking   int            `json:"non_breaking"`
	Informational int            `json:"informational"`
	ByKind        map[string]int `json:"by_kind"`
}

// InterfaceDiff is the diff endpoint response.
type InterfaceDiff struct {
	Changes []Change    `json:"changes"`
	Summary DiffSummary `json:"summary"`
}

// ChangeAction is the action a compatibility policy assigns to a change kind.
type ChangeAction string

const (
	// ChangeActionBreaking marks a change kind as breaking.
	ChangeActionBreaking ChangeAction = "breaking"
	// ChangeActionNote reports a change kind as a non-breaking note.
	ChangeActionNote ChangeAction = "note"
)

// CompatibilityPolicyRules maps each change kind to its action.
type CompatibilityPolicyRules struct {
	FunctionAdded   ChangeAction `json:"function_added"`
	FunctionRemoved ChangeAction `json:"function_removed"`
	FunctionChanged ChangeAction `json:"function_changed"`
	FunctionRenamed ChangeAction `json:"function_renamed"`
	TypeAdded       ChangeAction `json:"type_added"`
	TypeRemoved     ChangeAction `json:"type_removed"`
	TypeRenamed     ChangeAction `json:"type_renamed"`
	TypeChanged     ChangeAction `json:"type_changed"`
	EventAdded      ChangeAction `json:"event_added"`
	EventRemoved    ChangeAction `json:"event_removed"`
	EventRenamed    ChangeAction `json:"event_renamed"`
	EventChanged    ChangeAction `json:"event_changed"`
}

// CompatibilityPolicy is the resolved rule set echoed by the API.
type CompatibilityPolicy struct {
	Rules CompatibilityPolicyRules `json:"rules"`
}

// CompatibilityReason explains one compatibility rule outcome.
type CompatibilityReason struct {
	Breaking bool   `json:"breaking"`
	Path     string `json:"path"`
	Message  string `json:"message"`
}

// CompatibilityAssessment is the compatibility endpoint response.
type CompatibilityAssessment struct {
	Status  string                `json:"status"`
	Policy  CompatibilityPolicy   `json:"policy"`
	Reasons []CompatibilityReason `json:"reasons"`
	Diff    InterfaceDiff         `json:"diff"`
}

// FingerprintResponse is the fingerprint endpoint response.
type FingerprintResponse struct {
	ArtifactSHA256  string  `json:"artifact_sha256"`
	InterfaceSHA256 *string `json:"interface_sha256"`
}
