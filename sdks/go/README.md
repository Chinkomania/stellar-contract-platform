# Go client

A small, idiomatic Go client for the Observatory REST API. It uses only the Go
standard library and supports context-aware requests, API-key authentication,
configurable timeouts, and bounded response reads.

## Installation

```bash
go get github.com/Tech-Cred/stellar-contract-platform/sdks/go
```

From this repository:

```bash
cd sdks/go
go test ./...
go vet ./...
```

## Usage

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	observatory "github.com/Tech-Cred/stellar-contract-platform/sdks/go"
)

func main() {
	client, err := observatory.NewClient(observatory.Options{
		BaseURL:          "http://127.0.0.1:8080",
		APIKey:           "sco_<id>_<secret>",
		Timeout:          10 * time.Second,
		MaxResponseBytes: 8 * 1024 * 1024,
	})
	if err != nil {
		log.Fatal(err)
	}

	wasm, err := os.ReadFile("contract.wasm")
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	report, err := client.Inspect(ctx, wasm, true)
	if err != nil {
		var apiErr *observatory.APIError
		if errors.As(err, &apiErr) && apiErr.Code == "rate_limited" {
			// Back off and retry.
		}
		log.Fatal(err)
	}
	fmt.Println(report.Wasm.ArtifactSHA256)

	assessment, err := client.Compatibility(ctx, wasm, wasm, observatory.PolicyAdditive)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(assessment.Status)
}
```

## Supported endpoints

| Method | Endpoint | Client method |
| ------ | -------- | ------------- |
| `GET` | `/api/v1/health` | `Health` |
| `GET` | `/api/v1/readiness` | `Readiness` |
| `GET` | `/api/v1/version` | `Version` |
| `POST` | `/api/v1/contracts/inspect` | `Inspect` |
| `POST` | `/api/v1/contracts/spec` | `Spec` |
| `POST` | `/api/v1/contracts/diff` | `Diff` |
| `POST` | `/api/v1/contracts/compatibility` | `Compatibility` |
| `POST` | `/api/v1/contracts/fingerprint` | `Fingerprint` |
| `POST` | `/api/v1/contracts/security` | `Security` |

All methods take a `context.Context` as their first argument.

## Behavior

- **Authentication**: `Options.APIKey` is sent as `X-API-Key`; the key is never
  logged.
- **Timeouts**: `Options.Timeout` defaults to 30 seconds, applied to the HTTP
  client. Caller contexts can cancel or shorten a request.
- **Response bounds**: responses are read through `io.LimitReader` capped at
  `Options.MaxResponseBytes` (default 8 MiB). A bigger body returns
  `*ResponseTooLargeError`.
- **Errors**: non-2xx responses return `*APIError` with `StatusCode`, `Code`,
  `Message`, and optional RPC fields. The API error code is preserved. Malformed
  or unexpected envelopes return `*DecodeError`; invalid options return
  `*ConfigError`. Context cancellation returns the underlying context error.

## Tests

```bash
cd sdks/go
go test ./...
go vet ./...
```

The tests start a loopback `httptest` server and cover success responses, typed
API errors, context cancellation, malformed JSON, unexpected envelope kinds, and
oversized responses.
