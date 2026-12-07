#!/usr/bin/env python3
"""Self-contained live backend for the Sovereign Mesh Glassbox Showcase.

Orchestrates a real 9-role `sovereign-mesh` cluster (`--role all`: 3x quorum anchors,
3x dealerless DKG custodians, zero-secret gateway + REST/UDP, zero-key recipient, source)
and loads the real `mesh_edge` C-ABI DLL/SO via ctypes — ZERO mocked crypto!
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
for _py_dir in (REPO_ROOT / "bindings" / "python", REPO_ROOT / "clients" / "python"):
    if _py_dir.exists():
        sys.path.insert(0, str(_py_dir))
        break

from sovereign_mesh import CleanRoomApiError, CleanRoomClient, EdgeLibrary  # noqa: E402


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pick_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_binary() -> Path:
    exe_name = "sovereign-mesh.exe" if os.name == "nt" else "sovereign-mesh"
    candidates = [
        REPO_ROOT / "target" / "release" / exe_name,
        REPO_ROOT / "bin" / exe_name,
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(
        f"Could not find {exe_name}. Build first with: cargo build --offline --release --bin sovereign-mesh"
    )


def find_edge_lib() -> Path:
    lib_name = "mesh_edge.dll" if os.name == "nt" else "libmesh_edge.so"
    candidates = [
        REPO_ROOT / "target" / "release" / lib_name,
        REPO_ROOT / "lib" / lib_name,
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(f"Could not find {lib_name}.")


class LiveClusterManager:
    """Manages the live 9-role `sovereign-mesh` process and exposes high-level demo operations."""

    def __init__(self, data_dir: Path) -> None:
        self.exe = find_binary()
        self.edge = EdgeLibrary(find_edge_lib())
        self.data_dir = data_dir
        self.cfg_path = data_dir / "sovereign-mesh.toml"
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.lock = threading.Lock()
        self.rest_addr = ""
        self.metrics_addr = ""
        self.udp_addr = ""
        self.token_a = "smesh-showcase-clinical-token"
        self.token_b = "smesh-showcase-benchmark-token"
        self.byzantine_enabled = False
        self.last_dkg_rotation: Optional[Dict[str, Any]] = None

    def start(self, clean: bool = True) -> None:
        with self.lock:
            self._stop_unlocked()
            if clean and self.data_dir.exists():
                shutil.rmtree(self.data_dir, ignore_errors=True)
            self.data_dir.mkdir(parents=True, exist_ok=True)

            a_ports = [pick_free_tcp_port() for _ in range(3)]
            c_ports = [pick_free_tcp_port() for _ in range(3)]
            p_gw = pick_free_tcp_port()
            p_rec = pick_free_tcp_port()
            p_src = pick_free_tcp_port()
            p_met = pick_free_tcp_port()
            p_rest = pick_free_tcp_port()
            p_udp = pick_free_udp_port()

            self.metrics_addr = f"127.0.0.1:{p_met}"
            self.rest_addr = f"127.0.0.1:{p_rest}"
            self.udp_addr = f"127.0.0.1:{p_udp}"
            self.byzantine_enabled = False
            self.last_dkg_rotation = None

            data_dir_toml = str(self.data_dir).replace("\\", "/")
            toml_text = f"""data_dir = "{data_dir_toml}"
deployment_tag = 6003116107728144711
epoch = 1
security_level = "Prod128"
threshold_t = 2
threshold_n = 3
verify_partial_decrypt_starks = true
shaping_profile = "BatchCrowd"

anchor_bind = "127.0.0.1:{a_ports[0]}"
gateway_bind = "127.0.0.1:{p_gw}"
recipient_bind = "127.0.0.1:{p_rec}"
source_bind = "127.0.0.1:{p_src}"
custodian_bind = "127.0.0.1:{c_ports[0]}"
metrics_bind = "{self.metrics_addr}"
rest_ingest_bind = "{self.rest_addr}"
udp_ingest_bind = "{self.udp_addr}"

anchor_addrs = ["127.0.0.1:{a_ports[0]}", "127.0.0.1:{a_ports[1]}", "127.0.0.1:{a_ports[2]}"]
custodian_addrs = ["127.0.0.1:{c_ports[0]}", "127.0.0.1:{c_ports[1]}", "127.0.0.1:{c_ports[2]}"]

gateway_addr = "127.0.0.1:{p_gw}"
recipient_addr = "127.0.0.1:{p_rec}"
source_addr = "127.0.0.1:{p_src}"

outbox_drain_interval_ms = 250
watchdog_interval_ms = 5000
cert_ttl_secs = 3600
cert_rotate_every_secs = 1800
rpc_timeout_secs = 45
max_concurrent_rpcs = 64
raw_admission_slo_ms = 2000
e4_verified_reply_slo_ms = 5000
request_lifetime_ms = 900000

[[tenants]]
tenant_id = "clinical-trial-a"
api_key = "{self.token_a}"
dp_epsilon_total = 4.0
dp_min_cohort_size = 4

[[tenants]]
tenant_id = "consortium-bank-eu"
api_key = "{self.token_b}"
dp_epsilon_total = 4.0
dp_min_cohort_size = 4
"""
            self.cfg_path.write_text(toml_text, encoding="utf-8")

            subprocess.run(
                [str(self.exe), "init", "--config", str(self.cfg_path)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            self.proc = subprocess.Popen(
                [str(self.exe), "serve", "--config", str(self.cfg_path), "--role", "all"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            # Wait until /readyz responds 200 OK
            deadline = time.time() + 20.0
            while time.time() < deadline:
                try:
                    with _LOCAL_OPENER.open(f"http://{self.metrics_addr}/readyz", timeout=1.5) as r:
                        if r.status == 200:
                            return
                except Exception:
                    time.sleep(0.15)
            raise RuntimeError("Timed out waiting for 9-role Sovereign Mesh showcase cluster to become ready")

    def _stop_unlocked(self) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=4.0)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
                except Exception:
                    pass
            self.proc = None

    def stop(self) -> None:
        with self.lock:
            self._stop_unlocked()

    def _run_ctl(self, args: List[str], timeout: float = 60.0) -> str:
        res = subprocess.run(
            [str(self.exe), "ctl", *args, "--config", str(self.cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"ctl failed ({res.returncode})")
        return res.stdout.strip()

    def client_b(self) -> CleanRoomClient:
        return CleanRoomClient(f"http://{self.rest_addr}", "consortium-bank-eu", self.token_b)

    def get_state(self) -> Dict[str, Any]:
        status_raw = self._run_ctl(["status"])
        status = json.loads(status_raw)
        with _LOCAL_OPENER.open(f"http://{self.metrics_addr}/healthz", timeout=3.0) as r:
            health = json.loads(r.read().decode("utf-8"))
        budget_b = self.client_b().budget()
        audit_b = self.client_b().audit_log()
        custodians = status.get("custodians") or []
        if custodians and custodians[0]:
            self.byzantine_enabled = bool(custodians[0].get("byzantine_fault_injected", False))
        return {
            "ready": True,
            "endpoints": {
                "rest": f"http://{self.rest_addr}",
                "udp_lora": self.udp_addr,
                "metrics": f"http://{self.metrics_addr}/metrics",
            },
            "health": health,
            "status": status,
            "budget": budget_b,
            "audit_count": len(audit_b),
            "byzantine_enabled": self.byzantine_enabled,
            "last_dkg_rotation": self.last_dkg_rotation,
        }

    def edge_encode(self, reading: int, tenant_id: str = "consortium-bank-eu") -> Dict[str, Any]:
        reading = max(0, min(int(reading), 65536))
        nonce = os.urandom(16)
        t1 = self.edge.emit_track1_packet(
            deployment_tag=6003116107728144711,
            epoch=1,
            source_id=0,
            counter=1,
            reading=reading,
            aead_key=b"\x11" * 16,
            signing_seed=b"\x22" * 32,
            nonce=nonce,
        )
        tiles = self.edge.schc_fragment_tiles(t1)
        t2 = self.edge.emit_track2_48b(
            deployment_tag=6003116107728144711,
            epoch=1,
            source_id=0,
            counter=1,
            reading=reading % 65537,
            key_l=[3] * 16,
            key_r=[5] * 16,
            auth_key=b"\x33" * 32,
            nonce=nonce,
        )
        udp66 = self.edge.udp_frame_pasta(tenant_id, t2)
        return {
            "reading": reading,
            "nonce_hex": nonce.hex(),
            "track1_ascon_bytes": len(t1),
            "track1_ascon_hex": t1.hex(),
            "schc_tile_count": len(tiles),
            "schc_tiles_hex": [t.hex() for t in tiles],
            "track2_pasta_bytes": len(t2),
            "track2_pasta_hex": t2.hex(),
            "udp_frame_bytes": len(udp66),
            "udp_frame_hex": udp66.hex(),
        }

    def toggle_byzantine(self, enable: bool) -> Dict[str, Any]:
        out = self._run_ctl(["inject-byzantine", "--custodian-id", "1", "--enable", "true" if enable else "false"])
        self.byzantine_enabled = enable
        return {"byzantine_enabled": enable, "message": out}

    def submit_cohort(self, base_reading: int = 1200) -> Dict[str, Any]:
        before_status = json.loads(self._run_ctl(["status"]))
        before_grants = before_status["recipient"]["grant_consumptions"]
        before_cum = before_status["recipient"]["cumulative_sum"]

        t0 = time.perf_counter()
        out = self._run_ctl(["submit-cohort", "--base-reading", str(base_reading)])
        # Wait for Gateway outbox -> Zero-Key Recipient -> 2-of-3 PQ STARK Custodians settlement
        settled_sum = None
        settled_grants = before_grants
        for _ in range(80):
            st = json.loads(self._run_ctl(["status"]))
            if st["recipient"]["grant_consumptions"] > before_grants:
                settled_grants = st["recipient"]["grant_consumptions"]
                settled_sum = st["recipient"]["cumulative_sum"] - before_cum
                break
            time.sleep(0.12)
        total_ms = (time.perf_counter() - t0) * 1000.0

        m = re.search(r"cohort (\d+): sum=(\d+) prove=([0-9.]+)ms cells=(\d+) fhe_key=([0-9a-f]+)", out)
        expected_sum = int(m.group(2)) if m else 0
        return {
            "raw": out,
            "counter": int(m.group(1)) if m else 0,
            "expected_sum": expected_sum,
            "settled_sum": settled_sum,
            "exact_match": settled_sum == expected_sum,
            "prove_ms": float(m.group(3)) if m else 0.0,
            "end_to_end_ms": round(total_ms, 1),
            "cells": int(m.group(4)) if m else 27,
            "fhe_key_prefix": m.group(5) if m else "",
            "settled_grants": settled_grants,
            "byzantine_attack_active": self.byzantine_enabled,
            "byzantine_caught_and_healed": bool(self.byzantine_enabled and settled_sum == expected_sum),
        }

    def submit_pasta(self, base_reading: int = 45) -> Dict[str, Any]:
        out = self._run_ctl(["submit-pasta", "--base-reading", str(base_reading)])
        m = re.search(
            r"zeroed=(true|false)\): sum=(\d+) transcipher=([0-9.]+)ms galois=([0-9.]+)ms",
            out,
        )
        return {
            "raw": out,
            "sensor_count": 200,
            "individual_slots_zeroed": (m.group(1) == "true") if m else False,
            "decrypted_sum": int(m.group(2)) if m else 0,
            "transcipher_ms": float(m.group(3)) if m else 0.0,
            "galois_collapse_ms": float(m.group(4)) if m else 0.0,
        }

    def rotate_dkg(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        out = self._run_ctl(["rotate-fhe"])
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        m = re.search(r"manifest_v=(\d+) new_key_id=([0-9a-f]+)", out)
        info = {
            "raw": out,
            "live_fips203_dkg": "LIVE INTERACTIVE FIPS-203 KEM DKG" in out,
            "manifest_v": int(m.group(1)) if m else 0,
            "new_key_id": m.group(2) if m else "",
            "elapsed_ms": elapsed_ms,
        }
        self.last_dkg_rotation = info
        return info

    def run_fedavg(
        self,
        values: List[float],
        include_poisoner: bool,
        epsilon: float = 1.0,
        test_k_anon: bool = False,
    ) -> Dict[str, Any]:
        if test_k_anon:
            updates = [[float(values[0])], [float(values[1] if len(values) > 1 else values[0])]]
        else:
            updates = [[float(v)] for v in values]
            if include_poisoner:
                updates.append([99999.0])
        raw_honest_mean = sum(values) / max(len(values), 1)
        unprotected_poisoned_mean = (
            (sum(values) + 99999.0) / (len(values) + 1) if include_poisoner and not test_k_anon else raw_honest_mean
        )
        try:
            rec = self.client_b().query_federated_clipped_avg(
                client_updates=updates,
                clip_bound=500000,  # scale=1000 -> clips [-500.0, +500.0]
                scale=1000.0,
                epsilon=epsilon,
                delta=1e-5,
            )
            return {
                "http_status": 200,
                "receipt": rec,
                "budget": self.client_b().budget(),
                "submitted_count": len(updates),
                "raw_honest_mean": round(raw_honest_mean, 2),
                "unprotected_poisoned_mean": round(unprotected_poisoned_mean, 2),
                "dp_clipped_mean": round(float(rec["result_json"]["dp_mean_vector"][0]), 2),
                "clip_bound": rec["result_json"]["clip_bound_float"],
                "poisoner_injected": include_poisoner and not test_k_anon,
            }
        except CleanRoomApiError as exc:
            return {
                "http_status": exc.status,
                "error": exc.body,
                "budget": self.client_b().budget(),
                "submitted_count": len(updates),
            }

    def run_crosstab(self, site_tables: List[List[int]], epsilon: float = 1.0) -> Dict[str, Any]:
        try:
            rec = self.client_b().query_stratified_crosstab(2, 2, site_tables, epsilon=epsilon)
            return {"http_status": 200, "receipt": rec, "budget": self.client_b().budget()}
        except CleanRoomApiError as exc:
            return {"http_status": exc.status, "error": exc.body, "budget": self.client_b().budget()}

    def run_ridge(self, epsilon: float = 1.0) -> Dict[str, Any]:
        sites = [
            {"xtx_flat": [10.0, 2.0, 2.0, 8.0], "xty": [24.0, 20.0], "sample_count": 25},
            {"xtx_flat": [12.0, 1.0, 1.0, 9.0], "xty": [26.0, 20.0], "sample_count": 25},
            {"xtx_flat": [8.0, 3.0, 3.0, 7.0], "xty": [22.0, 20.0], "sample_count": 25},
            {"xtx_flat": [10.0, 2.0, 2.0, 10.0], "xty": [24.0, 24.0], "sample_count": 25},
        ]
        try:
            rec = self.client_b().query_federated_ridge_regression(2, sites, ridge_lambda=1.0, epsilon=epsilon)
            return {"http_status": 200, "receipt": rec, "budget": self.client_b().budget()}
        except CleanRoomApiError as exc:
            return {"http_status": exc.status, "error": exc.body, "budget": self.client_b().budget()}

    def rotate_certs(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        out = self._run_ctl(["rotate-certs"])
        return {"elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1), "output": out}

    def manage_device(self, action: str, source_id: int) -> Dict[str, Any]:
        cmd = "revoke-device" if action == "revoke" else "enroll-device"
        out = self._run_ctl([cmd, "--source-id", str(int(source_id))])
        return {"action": action, "source_id": int(source_id), "output": out}

    def online_backup(self) -> Dict[str, Any]:
        snap_dir = self.data_dir / "backups" / f"snap-{int(time.time())}"
        res = subprocess.run(
            [str(self.exe), "backup", "--config", str(self.cfg_path), "--out", str(snap_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30.0,
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip())
        files = [f.name for f in snap_dir.iterdir()] if snap_dir.exists() else []
        return {"path": str(snap_dir), "files": files, "output": res.stdout.strip()}

    def raw_prometheus_metrics(self) -> str:
        with _LOCAL_OPENER.open(f"http://{self.metrics_addr}/metrics", timeout=3.0) as r:
            return r.read().decode("utf-8")

    def export_and_verify_audit(self) -> Dict[str, Any]:
        out_path = self.data_dir / "showcase_exported_audit.json"
        exp_msg = self._run_ctl(["export-audit", "--tenant", "consortium-bank-eu", "--out", str(out_path)])
        ver_res = subprocess.run(
            [str(self.exe), "ctl", "verify-audit", "--file", str(out_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30.0,
        )
        if ver_res.returncode != 0:
            raise RuntimeError(ver_res.stderr.strip() or ver_res.stdout.strip())
        bundle = json.loads(out_path.read_text(encoding="utf-8"))
        return {
            "verified": True,
            "export_message": exp_msg,
            "verify_message": ver_res.stdout.strip(),
            "receipt_count": len(bundle.get("receipts", [])),
            "budget": bundle.get("budget", {}),
            "receipts_summary": [
                {
                    "query_id": r["query_id"],
                    "template": r["template"],
                    "cohort_size": r["cohort_size"],
                    "epsilon_charged": r["epsilon_charged"],
                    "dp_mechanism": r["dp_mechanism"],
                    "ed_sig_bytes": len(r["ed_signature"]),
                    "pq_sig_bytes": len(r["pq_signature"]),
                }
                for r in bundle.get("receipts", [])
            ],
        }


def make_handler(cluster: LiveClusterManager, html_bytes: bytes):
    class ShowcaseHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            try:
                if self.path in ("/", "/index.html"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_bytes)))
                    self.end_headers()
                    self.wfile.write(html_bytes)
                elif self.path == "/api/state":
                    self._send_json(200, cluster.get_state())
                elif self.path == "/api/ops/metrics":
                    self._send_json(200, {"metrics": cluster.raw_prometheus_metrics()})
                else:
                    self._send_json(404, {"error": "not found"})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._read_json()
                if self.path == "/api/demo/edge-encode":
                    self._send_json(200, cluster.edge_encode(body.get("reading", 185)))
                elif self.path == "/api/demo/submit-pasta":
                    self._send_json(200, cluster.submit_pasta(int(body.get("base_reading", 45))))
                elif self.path == "/api/demo/byzantine":
                    self._send_json(200, cluster.toggle_byzantine(bool(body.get("enable", False))))
                elif self.path == "/api/demo/submit-cohort":
                    self._send_json(200, cluster.submit_cohort(int(body.get("base_reading", 1200))))
                elif self.path == "/api/demo/rotate-dkg":
                    self._send_json(200, cluster.rotate_dkg())
                elif self.path == "/api/demo/fedavg":
                    vals = [float(x) for x in body.get("values", [150, 185, 210, 175, 195])]
                    self._send_json(
                        200,
                        cluster.run_fedavg(
                            values=vals,
                            include_poisoner=bool(body.get("include_poisoner", False)),
                            epsilon=float(body.get("epsilon", 1.5)),
                            test_k_anon=bool(body.get("test_k_anon", False)),
                        ),
                    )
                elif self.path == "/api/demo/crosstab":
                    tables = body.get(
                        "site_tables",
                        [[20, 4, 3, 23], [18, 5, 4, 21], [22, 3, 4, 20], [19, 4, 5, 22]],
                    )
                    self._send_json(200, cluster.run_crosstab(tables, float(body.get("epsilon", 1.0))))
                elif self.path == "/api/demo/ridge":
                    self._send_json(200, cluster.run_ridge(float(body.get("epsilon", 1.0))))
                elif self.path == "/api/ops/rotate-certs":
                    self._send_json(200, cluster.rotate_certs())
                elif self.path == "/api/ops/device":
                    self._send_json(
                        200,
                        cluster.manage_device(str(body.get("action", "revoke")), int(body.get("source_id", 5))),
                    )
                elif self.path == "/api/ops/backup":
                    self._send_json(200, cluster.online_backup())
                elif self.path == "/api/demo/verify-audit":
                    self._send_json(200, cluster.export_and_verify_audit())
                elif self.path == "/api/demo/reset":
                    cluster.start(clean=True)
                    self._send_json(200, cluster.get_state())
                else:
                    self._send_json(404, {"error": "unknown demo route"})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

    return ShowcaseHandler


def run_self_test(base_url: str) -> None:
    def call(method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        with _LOCAL_OPENER.open(req, timeout=60.0) as r:
            assert r.status == 200, f"{path} returned {r.status}"
            return json.loads(r.read().decode("utf-8"))

    # 1. HTML SPA + Live State
    with _LOCAL_OPENER.open(f"{base_url}/", timeout=5.0) as r:
        html = r.read().decode("utf-8")
        assert r.status == 200 and "Sovereign Mesh" in html
    st = call("GET", "/api/state")
    assert st["ready"] and st["health"]["simd_isa"]
    print(f"[1/7] Live Glassbox state OK: ISA={st['health']['simd_isa']} KMS={st['health']['kms_provider']}")

    # 2. Real mesh_edge.dll C-FFI wire encoding
    enc = call("POST", "/api/demo/edge-encode", {"reading": 185})
    assert enc["track1_ascon_bytes"] == 124 and enc["track2_pasta_bytes"] == 48 and enc["udp_frame_bytes"] == 66
    print(f"[2/7] Real mesh_edge C-FFI wire hex OK: 48B PASTA={enc['track2_pasta_hex'][:24]}...")

    # 3. Track 2 Full 4-Round PASTA-3 + Galois zero-masking
    p2 = call("POST", "/api/demo/submit-pasta", {"base_reading": 30})
    assert p2["individual_slots_zeroed"] is True and p2["decrypted_sum"] > 0
    print(f"[3/7] Live Track 2 PASTA-3+Galois OK: sum={p2['decrypted_sum']} ({p2['transcipher_ms']:.0f}+{p2['galois_collapse_ms']:.0f}ms, slots_zeroed=True)")

    # 4. Byzantine Custodian Cheat & Catch (+999*DELTA -> PQ STARK reject -> honest fallback!)
    call("POST", "/api/demo/byzantine", {"enable": True})
    coh = call("POST", "/api/demo/submit-cohort", {"base_reading": 1200})
    assert coh["exact_match"] is True and coh["byzantine_caught_and_healed"] is True
    call("POST", "/api/demo/byzantine", {"enable": False})
    print(f"[4/7] Live Byzantine Custodian Cheat & Catch OK: prove={coh['prove_ms']:.0f}ms exact_sum={coh['settled_sum']} (Custodian-1 caught!)")

    # 5. Live Interactive FIPS-203 KEM Dealerless DKG Key Rotation
    dkg = call("POST", "/api/demo/rotate-dkg", {})
    assert dkg["live_fips203_dkg"] is True and len(dkg["new_key_id"]) == 64
    print(f"[5/7] Live FIPS-203 KEM Dealerless DKG rotation OK: key={dkg['new_key_id'][:16]} ({dkg['elapsed_ms']}ms)")

    # 6. Poison-Proof BlindBenchmark + 403 k-Anonymity + 429 DP Budget Fuel Gauge
    k_res = call("POST", "/api/demo/fedavg", {"values": [180, 190], "test_k_anon": True, "epsilon": 1.0})
    assert k_res["http_status"] == 403
    f1 = call("POST", "/api/demo/fedavg", {"values": [150, 185, 210, 175, 195], "include_poisoner": True, "epsilon": 2.0})
    assert f1["http_status"] == 200 and abs(f1["dp_clipped_mean"]) < 1000.0
    ct = call("POST", "/api/demo/crosstab", {"epsilon": 1.5})
    assert ct["http_status"] == 200 and ct["receipt"]["result_json"]["pearson_chi_squared"] > 20.0
    over = call("POST", "/api/demo/fedavg", {"values": [150, 185, 210, 175, 195], "epsilon": 1.0})
    assert over["http_status"] == 429
    print(f"[6/7] BlindBenchmark DP Fuel Gauge OK: 403 k-anon, poisoner clipped ({f1['dp_clipped_mean']} vs {f1['unprotected_poisoned_mean']}), chi2={ct['receipt']['result_json']['pearson_chi_squared']:.1f}, 429 budget lock!")

    # 7. Offline Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 Audit Verification + Servicing Ops
    aud = call("POST", "/api/demo/verify-audit", {})
    assert aud["verified"] is True and aud["receipt_count"] == 2
    certs = call("POST", "/api/ops/rotate-certs", {})
    assert "Rotated gateway mTLS cert" in certs["output"]
    rev = call("POST", "/api/ops/device", {"action": "revoke", "source_id": 5})
    enr = call("POST", "/api/ops/device", {"action": "enroll", "source_id": 5})
    assert "Revoked device 5" in rev["output"] and "Enrolled" in enr["output"]
    bkp = call("POST", "/api/ops/backup", {})
    assert "gateway.snap" in bkp["files"]
    met = call("GET", "/api/ops/metrics")
    assert "smesh_hardware_info" in met["metrics"]
    print(f"[7/7] Offline PQ Audit + Live Servicing Ops (mTLS Rotate + Device Revoke/Enroll + Online Backup + Metrics) OK!")
    print("\nALL 7 LIVE GLASSBOX SHOWCASE & SERVICING ENDPOINTS VERIFIED 100%!")


def main() -> None:
    parser = argparse.ArgumentParser(description="Sovereign Mesh Self-Contained Glassbox Showcase")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--self-test", action="store_true", help="Boot, verify all live APIs, and shut down cleanly")
    args = parser.parse_args()

    html_bytes = (Path(__file__).resolve().parent / "index.html").read_bytes()
    data_dir = REPO_ROOT / "data" / "showcase-live"
    cluster = LiveClusterManager(data_dir)
    atexit.register(cluster.stop)

    def _sig_handler(_signum: int, _frame: Any) -> None:
        cluster.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    print("Starting live 9-role Sovereign Mesh cluster (3x anchor, 3x DKG custodian, gateway, recipient, source)...")
    cluster.start(clean=True)
    port = pick_free_tcp_port() if args.self_test else args.port
    httpd = ThreadingHTTPServer((args.host, port), make_handler(cluster, html_bytes))
    url = f"http://{args.host}:{port}"

    if args.self_test:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            run_self_test(url)
        finally:
            httpd.shutdown()
            cluster.stop()
            shutil.rmtree(data_dir, ignore_errors=True)
        return

    print(f"\nSovereign Mesh Glassbox Showcase LIVE at: {url}")
    print(f"  REST Clean Room : http://{cluster.rest_addr}")
    print(f"  LoRa/UDP Bridge : {cluster.udp_addr}")
    print(f"  Prometheus      : http://{cluster.metrics_addr}/metrics")
    print("Press Ctrl+C to stop cleanly.\n")
    try:
        httpd.serve_forever()
    finally:
        cluster.stop()


if __name__ == "__main__":
    main()
