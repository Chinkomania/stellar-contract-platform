"""Tests for the Observatory Python client.

The unit tests use a loopback mock HTTP server. The live tests start a real
``stellar-contract-platform api serve`` process on loopback when the built CLI
binary is available (set ``OBSERVATORY_CLI`` or build ``target/debug``).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[3]
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from observatory_client import (  # noqa: E402
    ApiError,
    ConfigError,
    CreateJobRequest,
    CreateKeyRequest,
    CreateWebhookRequest,
    DecodeError,
    ObservatoryClient,
    TimeoutError,
    UpdateWebhookRequest,
)


def envelope(kind: str, data: Any) -> str:
    return json.dumps(
        {
            "schema_version": "1.0",
            "kind": kind,
            "tool": "stellar-contract-platform",
            "version": "0.1.0",
            "data": data,
        }
    )


WASM_REPORT = {
    "size_bytes": 4,
    "version": 1,
    "artifact_sha256": "a" * 64,
    "type_count": 0,
    "function_count": 1,
    "table_count": 0,
    "global_count": 0,
    "memories": [],
    "imports": [],
    "exports": [],
    "custom_sections": [],
    "code_section_bytes": 1,
    "has_contract_spec": True,
    "contract_spec_bytes": None,
    "truncated": False,
}


class MockServer:
    def __init__(self, handler: Callable[[Dict[str, Any]], Tuple[int, Dict[str, str], str]]):
        self.requests: List[Dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length else b""
                request = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {key.lower(): value for key, value in self.headers.items()},
                    "body": raw_body.decode("utf-8"),
                }
                outer.requests.append(request)
                status, headers, body = handler(request)
                encoded = body.encode("utf-8")
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except OSError:
                    pass

            do_GET = _handle
            do_POST = _handle
            do_PATCH = _handle
            do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:{0}".format(self.server.server_address[1])

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def __enter__(self) -> "MockServer":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


class ClientUnitTests(unittest.TestCase):
    def test_sends_api_key_and_typed_inspect_request(self) -> None:
        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return (
                200,
                {"Content-Type": "application/json"},
                envelope(
                    "inspect",
                    {"wasm": WASM_REPORT, "interface": None, "audit": None},
                ),
            )

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url + "/", api_key="sco_test_secret")
            report = client.inspect(b"\x00asm", security=True)

        self.assertEqual(report.wasm.artifact_sha256, "a" * 64)
        self.assertTrue(report.wasm.has_contract_spec)
        self.assertIsNone(report.interface)
        self.assertIsNone(report.audit)
        self.assertEqual(client.base_url, mock.url)
        request = mock.requests[0]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["path"], "/api/v1/contracts/inspect")
        self.assertEqual(request["headers"]["x-api-key"], "sco_test_secret")
        self.assertEqual(request["headers"]["content-type"], "application/json")
        body = json.loads(request["body"])
        self.assertEqual(body, {"wasm_base64": "AGFzbQ==", "security": True})

    def test_maps_typed_api_errors_and_preserves_code(self) -> None:
        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return (
                400,
                {
                    "Content-Type": "application/json",
                    "X-Request-Id": "req-123",
                },
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "kind": "error",
                        "code": "wasm",
                        "message": "malformed WASM artifact",
                    }
                ),
            )

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url, max_retries=2)
            with self.assertRaises(ApiError) as caught:
                client.inspect(b"\x00asm")
        error = caught.exception
        self.assertEqual(error.status, 400)
        self.assertEqual(error.code, "wasm")
        self.assertEqual(error.message, "malformed WASM artifact")
        self.assertEqual(error.request_id, "req-123")
        self.assertEqual(len(mock.requests), 1)
        self.assertNotIn("error", error.message.lower())

    def test_retries_retryable_status_and_honors_retry_after(self) -> None:
        responses = [
            (
                429,
                {"Retry-After": "0", "Content-Type": "application/json"},
                json.dumps({"code": "rate_limited", "message": "slow down"}),
            ),
            (
                503,
                {"Content-Type": "application/json"},
                json.dumps({"code": "internal", "message": "busy"}),
            ),
            (
                200,
                {"Content-Type": "application/json"},
                envelope("health", {"status": "ok"}),
            ),
        ]

        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return responses.pop(0)

        with MockServer(handler) as mock:
            client = ObservatoryClient(
                mock.url, max_retries=2, backoff_factor=0.001, timeout=5.0
            )
            health = client.health()
        self.assertEqual(health.status, "ok")
        self.assertEqual(len(mock.requests), 3)

    def test_exhausted_retries_raise_last_api_error(self) -> None:
        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return (
                503,
                {"Content-Type": "application/json"},
                json.dumps({"code": "internal", "message": "busy"}),
            )

        with MockServer(handler) as mock:
            client = ObservatoryClient(
                mock.url, max_retries=1, backoff_factor=0.001, timeout=5.0
            )
            with self.assertRaises(ApiError) as caught:
                client.health()
        self.assertEqual(caught.exception.status, 503)
        self.assertEqual(caught.exception.code, "internal")
        self.assertEqual(len(mock.requests), 2)

    def test_non_retryable_errors_are_not_retried(self) -> None:
        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return (
                401,
                {"Content-Type": "application/json"},
                json.dumps({"code": "unauthorized", "message": "no key"}),
            )

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url, max_retries=3, backoff_factor=0.001)
            with self.assertRaises(ApiError) as caught:
                client.health()
        self.assertEqual(caught.exception.code, "unauthorized")
        self.assertEqual(len(mock.requests), 1)

    def test_timeout_raises_typed_timeout_error(self) -> None:
        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            time.sleep(0.3)
            return 200, {"Content-Type": "application/json"}, envelope("health", {"status": "ok"})

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url, timeout=0.05, max_retries=0)
            with self.assertRaises(TimeoutError):
                client.health()

    def test_malformed_or_wrong_kind_responses_raise_decode_error(self) -> None:
        bodies = [
            (200, {"Content-Type": "application/json"}, "not json"),
            (
                200,
                {"Content-Type": "application/json"},
                envelope("compat", {"status": "compatible"}),
            ),
        ]

        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            return bodies.pop(0)

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url, max_retries=0)
            with self.assertRaises(DecodeError):
                client.health()
            with self.assertRaises(DecodeError):
                client.health()

    def test_request_models_and_query_parameters(self) -> None:
        job = {
            "id": "job-1",
            "kind": "analysis",
            "state": "queued",
            "attempts": 0,
            "max_attempts": 3,
            "idempotency_key": "k1",
            "created_at": 1,
            "started_at": None,
            "finished_at": None,
            "error": None,
            "result": None,
        }

        def handler(request: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
            if request["path"].startswith("/api/v1/jobs?limit=2&cursor=abc"):
                return (
                    200,
                    {"Content-Type": "application/json"},
                    envelope(
                        "jobs",
                        {
                            "items": [job],
                            "count": 1,
                            "has_more": False,
                            "next_cursor": None,
                        },
                    ),
                )
            if request["method"] == "POST" and request["path"] == "/api/v1/jobs":
                return 201, {"Content-Type": "application/json"}, envelope("job", job)
            if request["path"] == "/api/v1/contracts/events":
                return 200, {"Content-Type": "application/json"}, envelope("events", [])
            return (
                404,
                {"Content-Type": "application/json"},
                json.dumps({"code": "not_found", "message": "no"}),
            )

        with MockServer(handler) as mock:
            client = ObservatoryClient(mock.url)
            page = client.list_jobs(limit=2, cursor="abc")
            self.assertEqual(page.count, 1)
            self.assertEqual(page.items[0].id, "job-1")
            self.assertFalse(page.has_more)
            created = client.create_job(
                CreateJobRequest(kind="analysis", idempotency_key="k1", max_attempts=3)
            )
            self.assertEqual(created.state, "queued")
            events = client.events(
                {"events": []}, event_type="contract", limit=5
            )
            self.assertEqual(events, [])
        self.assertEqual(
            json.loads(mock.requests[1]["body"]),
            {"kind": "analysis", "idempotency_key": "k1", "max_attempts": 3},
        )
        self.assertEqual(
            json.loads(mock.requests[2]["body"]),
            {"fixture": {"events": []}, "type": "contract", "limit": 5},
        )

    def test_request_model_serialization(self) -> None:
        self.assertEqual(
            CreateKeyRequest(role="viewer", label="ci", scopes=["read_health"]).to_dict(),
            {"role": "viewer", "label": "ci", "scopes": ["read_health"]},
        )
        self.assertEqual(
            CreateWebhookRequest(
                url="https://example.com/hook", events=["analysis_completed"]
            ).to_dict(),
            {"url": "https://example.com/hook", "events": ["analysis_completed"]},
        )
        self.assertEqual(
            UpdateWebhookRequest(active=False).to_dict(), {"active": False}
        )

    def test_rejects_invalid_configuration(self) -> None:
        with self.assertRaises(ConfigError):
            ObservatoryClient("ftp://example.com")
        with self.assertRaises(ConfigError):
            ObservatoryClient("http://127.0.0.1:1", timeout=0)
        with self.assertRaises(ConfigError):
            ObservatoryClient("http://127.0.0.1:1", max_retries=-1)
        with self.assertRaises(ConfigError):
            ObservatoryClient("http://127.0.0.1:1", backoff_factor=-1)
        with self.assertRaises(ConfigError):
            ObservatoryClient("http://127.0.0.1:1").inspect("not bytes")  # type: ignore[arg-type]


def _cli_binary() -> Path | None:
    candidates: List[Path] = []
    if os.environ.get("OBSERVATORY_CLI"):
        candidates.append(Path(os.environ["OBSERVATORY_CLI"]))
    candidates.extend(
        [
            ROOT / "target" / "debug" / "stellar-contract-platform",
            ROOT / "target" / "debug" / "stellar-contract-platform.exe",
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class LiveApiTests(unittest.TestCase):
    process: subprocess.Popen
    base_url: str
    developer_key = "sco_pydev_secret"
    viewer_key = "sco_pyview_secret"
    admin_key = "sco_pyadmin_secret"

    @classmethod
    def setUpClass(cls) -> None:
        binary = _cli_binary()
        if binary is None:
            raise unittest.SkipTest(
                "observatory CLI binary not built; run `cargo build -p observatory-cli` "
                "or set OBSERVATORY_CLI"
            )
        port = _free_port()
        cls.base_url = "http://127.0.0.1:{0}".format(port)
        command = [
            str(binary),
            "api",
            "serve",
            "--bind",
            "127.0.0.1:{0}".format(port),
            "--key",
            "developer:" + cls.developer_key,
            "--key",
            "viewer:" + cls.viewer_key,
            "--key",
            "admin:" + cls.admin_key,
            "--rate-limit",
            "10000",
        ]
        cls.process = subprocess.Popen(
            command,
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 15.0
        last_error: Exception | None = None
        while time.time() < deadline:
            if cls.process.poll() is not None:
                stderr = cls.process.stderr.read() if cls.process.stderr else ""
                raise RuntimeError(
                    "API server exited with {0}: {1}".format(cls.process.returncode, stderr)
                )
            try:
                with urllib.request.urlopen(cls.base_url + "/api/v1/health", timeout=1.0):
                    return
            except Exception as error:  # pragma: no cover - startup polling
                last_error = error
                time.sleep(0.1)
        cls.tearDownClass()
        raise RuntimeError("API server did not become ready: {0}".format(last_error))

    @classmethod
    def tearDownClass(cls) -> None:
        process = getattr(cls, "process", None)
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if process.stderr is not None:
            process.stderr.close()

    def client(self, api_key: str | None = None, **kwargs: Any) -> ObservatoryClient:
        return ObservatoryClient(self.base_url, api_key=api_key, timeout=10.0, **kwargs)

    def test_contract_analysis_round_trip(self) -> None:
        baseline = (ROOT / "fixtures" / "compat" / "baseline.wasm").read_bytes()
        head = (ROOT / "fixtures" / "compat" / "head.wasm").read_bytes()
        negative_baseline = (
            ROOT / "fixtures" / "compat" / "negative" / "baseline.wasm"
        ).read_bytes()
        negative_head = (
            ROOT / "fixtures" / "compat" / "negative" / "head.wasm"
        ).read_bytes()
        client = self.client(self.developer_key)

        self.assertEqual(client.health().status, "ok")
        readiness = client.readiness()
        self.assertEqual(readiness.status, "ready")
        self.assertTrue(readiness.auth_required)
        version = client.version()
        self.assertEqual(version.api_version, "v1")
        catalog = client.error_catalog()
        self.assertTrue(any(entry.code == "unauthorized" for entry in catalog))

        inspected = client.inspect(head, security=True)
        self.assertTrue(inspected.wasm.has_contract_spec)
        self.assertIsNotNone(inspected.interface)
        assert inspected.interface is not None
        self.assertTrue(inspected.interface.functions)
        self.assertIsNotNone(inspected.audit)

        spec = client.spec(head)
        self.assertTrue(spec.spec.functions)
        self.assertEqual(spec.summary.functions, len(spec.spec.functions))

        diff = client.diff(baseline, head)
        self.assertTrue(any(change.kind == "function_added" for change in diff.changes))

        assessment = client.compatibility(baseline, head, "strict")
        self.assertEqual(assessment.status, "compatible")
        self.assertEqual(assessment.policy.rules["function_added"], "note")
        self.assertEqual(assessment.policy.rules["function_removed"], "breaking")

        incompatible = client.compatibility(negative_baseline, negative_head, "strict")
        self.assertEqual(incompatible.status, "incompatible")
        self.assertTrue(any(reason.breaking for reason in incompatible.reasons))

        fingerprint = client.fingerprint(head)
        self.assertEqual(len(fingerprint.artifact_sha256), 64)
        self.assertIsNotNone(fingerprint.interface_sha256)
        assert fingerprint.interface_sha256 is not None
        self.assertEqual(len(fingerprint.interface_sha256), 64)

        audit = client.security(head)
        self.assertIn(audit.status, ("PASS", "WARN", "ERROR"))
        self.assertEqual(client.events({"events": []}), [])

    def test_errors_carry_stable_codes(self) -> None:
        head = (ROOT / "fixtures" / "compat" / "head.wasm").read_bytes()

        with self.assertRaises(ApiError) as caught:
            self.client(None, max_retries=0).inspect(head)
        self.assertEqual(caught.exception.status, 401)
        self.assertEqual(caught.exception.code, "unauthorized")

        with self.assertRaises(ApiError) as caught:
            self.client(self.viewer_key, max_retries=0).inspect(head)
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(caught.exception.code, "forbidden")

        with self.assertRaises(ApiError) as caught:
            self.client(self.developer_key, max_retries=0).compatibility(
                head, head, "wild"
            )
        self.assertEqual(caught.exception.status, 400)
        self.assertEqual(caught.exception.code, "bad_request")

        with self.assertRaises(ApiError) as caught:
            self.client(self.developer_key, max_retries=0).inspect(b"not wasm")
        self.assertEqual(caught.exception.status, 400)
        self.assertEqual(caught.exception.code, "wasm")

    def test_management_endpoints(self) -> None:
        admin = self.client(self.admin_key, max_retries=0)

        created_key = admin.create_key(
            CreateKeyRequest(role="viewer", label="python-sdk-live")
        )
        self.assertTrue(created_key.plaintext.startswith("sco_"))
        keys = admin.list_keys(limit=50)
        self.assertTrue(any(record.id == created_key.id for record in keys.items))
        revoked = admin.revoke_key(created_key.id)
        self.assertEqual(revoked.id, created_key.id)
        self.assertTrue(revoked.revoked)

        hook = admin.create_webhook(
            CreateWebhookRequest(
                url="https://example.com/hook",
                events=["analysis_completed"],
            )
        )
        self.assertTrue(hook.secret)
        self.assertTrue(hook.active)
        listed_hooks = admin.list_webhooks(limit=50)
        self.assertTrue(any(item.id == hook.id for item in listed_hooks.items))
        fetched = admin.get_webhook(hook.id)
        self.assertEqual(fetched.url, "https://example.com/hook")
        updated = admin.update_webhook(hook.id, UpdateWebhookRequest(active=False))
        self.assertFalse(updated.active)
        deleted = admin.delete_webhook(hook.id)
        self.assertTrue(deleted.deleted)
        with self.assertRaises(ApiError) as caught:
            admin.get_webhook(hook.id)
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual(caught.exception.code, "not_found")

        developer = self.client(self.developer_key, max_retries=0)
        job = developer.create_job(
            CreateJobRequest(kind="analysis", idempotency_key="python-sdk-live")
        )
        self.assertEqual(job.state, "queued")
        jobs = developer.list_jobs(limit=50)
        self.assertTrue(any(item.id == job.id for item in jobs.items))
        fetched_job = developer.get_job(job.id)
        self.assertEqual(fetched_job.id, job.id)
        cancelled = developer.cancel_job(job.id)
        self.assertEqual(cancelled.id, job.id)
        self.assertTrue(cancelled.cancelled)

        audit = admin.list_audit_events(limit=50)
        self.assertIsInstance(audit.items, list)


if __name__ == "__main__":
    unittest.main()
