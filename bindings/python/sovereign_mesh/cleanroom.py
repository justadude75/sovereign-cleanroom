"""Zero-dependency Python REST client for Sovereign Mesh Multi-Tenant & Clean Room APIs."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence


class CleanRoomApiError(RuntimeError):
    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


class CleanRoomClient:
    """Client for Sovereign Mesh Gateway REST HTTP/JSON & Clean Room endpoints."""

    def __init__(
        self,
        base_url: str,
        tenant_id: str,
        api_key: str,
        timeout_secs: float = 45.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id
        self.api_key = api_key
        self.timeout_secs = timeout_secs

    def _req(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if ("127.0.0.1" in self.base_url or "localhost" in self.base_url)
            else urllib.request.build_opener()
        )
        try:
            with opener.open(req, timeout=self.timeout_secs) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise CleanRoomApiError(exc.code, body) from exc

    def list_tenants(self) -> List[str]:
        return self._req("GET", "/api/v1/tenants")["tenants"]

    def ingest_track1(self, packet_bytes: bytes, reading_hint: Optional[int] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"packet_b64": base64.b64encode(packet_bytes).decode("ascii")}
        if reading_hint is not None:
            body["reading_hint"] = reading_hint
        return self._req("POST", f"/api/v1/tenants/{self.tenant_id}/ingest/track1", body)

    def flush_track1(self) -> Dict[str, Any]:
        return self._req("POST", f"/api/v1/tenants/{self.tenant_id}/flush/track1", {})

    def ingest_track2(
        self, nonce: bytes, packets_48b: Sequence[bytes], weights: Optional[Sequence[int]] = None
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "nonce_hex": nonce.hex(),
            "packets_48b_b64": [base64.b64encode(p).decode("ascii") for p in packets_48b],
        }
        if weights is not None:
            body["weights"] = list(weights)
        return self._req("POST", f"/api/v1/tenants/{self.tenant_id}/ingest/track2", body)

    def analytics(self) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/tenants/{self.tenant_id}/analytics")

    # ---- Enterprise Cryptographic Clean Room APIs ----

    def budget(self) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/cleanroom/{self.tenant_id}/budget")

    def audit_log(self) -> List[Dict[str, Any]]:
        return self._req("GET", f"/api/v1/cleanroom/{self.tenant_id}/audit")["receipts"]

    def query_clinical_stats(self, epsilon: float = 1.0, sensitivity: float = 100.0) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {"template": "clinical_cohort_stats", "epsilon": epsilon, "sensitivity": sensitivity},
        )

    def query_consortium_weighted_risk(
        self,
        nonce: bytes,
        packets_48b: Sequence[bytes],
        weights: Sequence[int],
        epsilon: float = 1.0,
        sensitivity: float = 50.0,
    ) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "consortium_weighted_risk",
                "nonce_hex": nonce.hex(),
                "packets_48b_b64": [base64.b64encode(p).decode("ascii") for p in packets_48b],
                "weights": list(weights),
                "epsilon": epsilon,
                "sensitivity": sensitivity,
            },
        )

    def query_federated_clipped_avg(
        self,
        client_updates: Sequence[Sequence[float]],
        clip_bound: int = 5000,
        scale: float = 1000.0,
        epsilon: float = 1.5,
        delta: float = 1e-5,
    ) -> Dict[str, Any]:
        dims = len(client_updates[0]) if client_updates else 0
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "federated_clipped_avg",
                "dims": dims,
                "scale": scale,
                "clip_bound": clip_bound,
                "client_updates": [list(u) for u in client_updates],
                "epsilon": epsilon,
                "delta": delta,
            },
        )

    def query_carbon_mrv(
        self, cap_threshold: int, epsilon: float = 1.0, sensitivity: float = 50.0
    ) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "carbon_mrv_compliance",
                "cap_threshold": cap_threshold,
                "epsilon": epsilon,
                "sensitivity": sensitivity,
            },
        )

    def query_sealed_governance(
        self,
        quorum_threshold: int,
        pass_threshold: int,
        epsilon: float = 1.0,
        sensitivity: float = 10.0,
    ) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "sealed_governance_tally",
                "quorum_threshold": quorum_threshold,
                "pass_threshold": pass_threshold,
                "epsilon": epsilon,
                "sensitivity": sensitivity,
            },
        )

    def query_federated_ridge_regression(
        self,
        num_features: int,
        site_stats: Sequence[Dict[str, Any]],
        ridge_lambda: float = 1.0,
        scale: float = 100.0,
        clip_bound: int = 100_000,
        epsilon: float = 1.0,
        delta: float = 1e-5,
    ) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "federated_ridge_regression",
                "num_features": num_features,
                "ridge_lambda": ridge_lambda,
                "scale": scale,
                "clip_bound": clip_bound,
                "site_stats": list(site_stats),
                "epsilon": epsilon,
                "delta": delta,
            },
        )

    def query_stratified_crosstab(
        self,
        rows: int,
        cols: int,
        site_tables: Sequence[Sequence[int]],
        epsilon: float = 1.0,
    ) -> Dict[str, Any]:
        return self._req(
            "POST",
            f"/api/v1/cleanroom/{self.tenant_id}/query",
            {
                "template": "stratified_crosstab",
                "rows": rows,
                "cols": cols,
                "site_tables": [list(t) for t in site_tables],
                "epsilon": epsilon,
            },
        )
