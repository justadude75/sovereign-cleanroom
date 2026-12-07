#!/usr/bin/env python3
"""
1-Command Reproducible Proof: "Canary PII vs. Sovereign Confidential OTLP Firewall"
===================================================================================
Sends real OpenTelemetry OTLP/JSON telemetry deliberately stuffed with toxic Canary PII
(user.email="ceo@bank.com", ssn="123-45-6789", session.id="sess-canary-999") into the
live native Rust OTLP Firewall (`sovereign-mesh otlp-firewall`) and proves:
  1. 0 bytes of any Canary PII string appear in the upstream scrubbed output.
  2. Individual per-user slots are mathematically zeroed via BFV Galois slot-collapse.
  3. Exact aggregate sum matches cleartext ground truth (0 numerical error).

Usage:
    python examples/canary_pii_demo.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

CANARIES = ["ceo@bank.com", "cfo@bank.com", "123-45-6789", "987-65-4321", "sess-canary-"]

OTLP_PAYLOAD = {
    "resourceMetrics": [
        {
            "scopeMetrics": [
                {
                    "metrics": [
                        {
                            "name": "checkout.latency_ms",
                            "gauge": {
                                "dataPoints": [
                                    {
                                        "asDouble": 120.0,
                                        "attributes": [
                                            {"key": "user.email", "value": {"stringValue": "ceo@bank.com"}},
                                            {"key": "ssn", "value": {"stringValue": "123-45-6789"}},
                                            {"key": "session.id", "value": {"stringValue": "sess-canary-001"}},
                                        ],
                                    },
                                    {
                                        "asDouble": 180.0,
                                        "attributes": [
                                            {"key": "user.email", "value": {"stringValue": "cfo@bank.com"}},
                                            {"key": "ssn", "value": {"stringValue": "987-65-4321"}},
                                            {"key": "session.id", "value": {"stringValue": "sess-canary-002"}},
                                        ],
                                    },
                                    {
                                        "asDouble": 240.0,
                                        "attributes": [
                                            {"key": "user.email", "value": {"stringValue": "vp@bank.com"}},
                                            {"key": "session.id", "value": {"stringValue": "sess-canary-003"}},
                                        ],
                                    },
                                    {
                                        "asDouble": 310.0,
                                        "attributes": [
                                            {"key": "user.email", "value": {"stringValue": "analyst@bank.com"}},
                                            {"key": "session.id", "value": {"stringValue": "sess-canary-004"}},
                                        ],
                                    },
                                ]
                            },
                        }
                    ]
                }
            ]
        }
    ]
}


def find_binary() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exe = "sovereign-mesh.exe" if os.name == "nt" else "sovereign-mesh"
    cand = os.path.join(root, "target", "release", exe)
    if os.path.exists(cand):
        return cand
    raise FileNotFoundError(f"Build release binary first: cargo build --release ({cand})")


def main() -> int:
    bin_path = find_binary()
    http_port = 14318
    grpc_port = 14317
    print("=========================================================================")
    print("  CANARY PII vs. SOVEREIGN CONFIDENTIAL OTLP FIREWALL (LIVE PROOF)")
    print("=========================================================================")
    print("[1/3] Starting native Rust OTLP Firewall (gRPC :14317 / HTTP :14318)...")
    proc = subprocess.Popen(
        [
            bin_path,
            "otlp-firewall",
            "--grpc-bind",
            f"127.0.0.1:{grpc_port}",
            "--http-bind",
            f"127.0.0.1:{http_port}",
            "--min-cohort",
            "4",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # Wait for OTLP firewall /healthz
        for _ in range(30):
            try:
                with opener.open(f"http://127.0.0.1:{http_port}/healthz", timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.25)

        raw_in = json.dumps(OTLP_PAYLOAD).encode("utf-8")
        print(f"[2/3] Firing {len(raw_in)} B raw OTLP payload stuffed with Canary PII:")
        print("      user.email='ceo@bank.com', ssn='123-45-6789', session.id='sess-canary-001..004'")
        print("      True latency sum = 120 + 180 + 240 + 310 = 850 ms")

        req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/v1/metrics",
            data=raw_in,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=15) as resp:
                out_raw = resp.read().decode("utf-8")
                status = resp.status
        except urllib.error.HTTPError as e:
            print(f"HTTP {e.code} body: {e.read().decode('utf-8', errors='replace')}", file=sys.stderr)
            raise

        leaked = [c for c in CANARIES if c in out_raw]
        parsed = json.loads(out_raw)
        print(f"\n[3/3] Upstream Collector Received (HTTP {status}):")
        print(json.dumps(parsed, indent=2))
        print("\n-------------------------------------------------------------------------")
        print(f"  Canary PII Strings Found Upstream : {len(leaked)} (MUST BE 0)")
        print(f"  PII Attributes Dropped by Firewall: {parsed.get('pii_attributes_dropped')}")
        print(f"  Session IDs Pseudonymized (BLAKE3): {parsed.get('pii_attributes_pseudonymized')}")
        print(f"  Individual BFV Slots Zeroed       : {parsed.get('individual_slots_zeroed')}")
        print(f"  Exact Homomorphic Aggregate Sum   : {parsed.get('collapsed_sum')} (Ground Truth: 850)")
        print("-------------------------------------------------------------------------")

        if leaked or not parsed.get("individual_slots_zeroed") or parsed.get("collapsed_sum") != 850:
            print("FAIL: Canary PII check failed!", file=sys.stderr)
            return 1
        print("PASS: 0 BYTES OF CANARY PII LEAKED · EXACT AGGREGATE RECOVERED!")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
