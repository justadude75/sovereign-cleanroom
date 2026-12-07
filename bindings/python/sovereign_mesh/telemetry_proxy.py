"""Zero-Plaintext OpenTelemetry (OTLP/JSON) -> Sovereign Mesh Edge Confidentiality Proxy.

Converts standard OTLP/JSON numeric gauge/sum metric points into NIST SP 800-232 Ascon-AEAD128
packets (via `mesh_edge` C-FFI) and forwards them to Sovereign Mesh's REST or UDP gateway so
central collectors never observe raw per-user or per-host telemetry values.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List
from .cleanroom import CleanRoomClient
from .edge import EdgeLibrary


class OtlpConfidentialProxy:
    def __init__(
        self,
        edge: EdgeLibrary,
        client: CleanRoomClient,
        deployment_tag: int,
        epoch: int,
        source_id: int,
        aead_key: bytes,
        signing_seed: bytes,
    ) -> None:
        self.edge = edge
        self.client = client
        self.deployment_tag = deployment_tag
        self.epoch = epoch
        self.source_id = source_id
        self.aead_key = aead_key
        self.signing_seed = signing_seed

    def ingest_otlp_metrics_json(self, otlp_payload: Dict[str, Any], counter: int) -> List[Dict[str, Any]]:
        """Extract numeric dataPoints from an OTLP/JSON export, seal via Ascon-AEAD128, and ship."""
        responses: List[Dict[str, Any]] = []
        for rm in otlp_payload.get("resourceMetrics", []):
            for sm in rm.get("scopeMetrics", []):
                for metric in sm.get("metrics", []):
                    pts = (
                        metric.get("gauge", {}).get("dataPoints", [])
                        or metric.get("sum", {}).get("dataPoints", [])
                    )
                    for pt in pts:
                        raw_val = int(round(float(pt.get("asInt", pt.get("asDouble", 0)))))
                        bounded = max(0, min(raw_val, (1 << 24) - 1))
                        pkt = self.edge.emit_track1_packet(
                            deployment_tag=self.deployment_tag,
                            epoch=self.epoch,
                            source_id=self.source_id,
                            counter=counter,
                            reading=bounded,
                            aead_key=self.aead_key,
                            signing_seed=self.signing_seed,
                            nonce=os.urandom(16),
                        )
                        responses.append(self.client.ingest_track1(pkt))
        return responses
