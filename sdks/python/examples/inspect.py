#!/usr/bin/env python3
"""Inspect a contract and check compatibility against a local Observatory API.

Usage:
    PYTHONPATH=sdks/python/src python sdks/python/examples/inspect.py \
        http://127.0.0.1:8080 sco_<id>_<secret> path/to/contract.wasm
"""

from __future__ import annotations

import sys
from pathlib import Path

from observatory_client import ApiError, ObservatoryClient


def main(argv: list) -> int:
    if len(argv) != 4:
        print(
            "usage: inspect.py BASE_URL API_KEY WASM",
            file=sys.stderr,
        )
        return 2
    base_url, api_key, wasm_path = argv[1], argv[2], argv[3]
    wasm = Path(wasm_path).read_bytes()
    client = ObservatoryClient(
        base_url=base_url,
        api_key=api_key,
        timeout=10.0,
        max_retries=2,
    )
    try:
        readiness = client.readiness()
        print("readiness: {0} (auth required: {1})".format(readiness.status, readiness.auth_required))
        report = client.inspect(wasm, security=True)
        print("artifact_sha256: {0}".format(report.wasm.artifact_sha256))
        print("has_contract_spec: {0}".format(report.wasm.has_contract_spec))
        if report.interface is not None:
            print("functions: {0}".format(len(report.interface.functions)))
        if report.audit is not None:
            print("audit: {0} ({1} findings)".format(report.audit.status, len(report.audit.findings)))
        fingerprint = client.fingerprint(wasm)
        print("interface_sha256: {0}".format(fingerprint.interface_sha256))
        assessment = client.compatibility(wasm, wasm, policy="strict")
        print("compatibility: {0}".format(assessment.status))
    except ApiError as error:
        print(
            "API error HTTP {0} [{1}]: {2}".format(error.status, error.code, error.message),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
