"""Drop-in Flower (`flwr`) / PyTorch Poison-Resistant DP-FedAvg Strategy backed by Sovereign Mesh.

Replaces insecure plaintext parameter servers with BFV $L_\\infty$-clipped homomorphic aggregation,
2-of-3 PQ STARK verifiable threshold custodians, and calibrated (epsilon, delta)-DP Gaussian noise.
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple
from .cleanroom import CleanRoomClient


class SovereignMeshFedAvgAggregator:
    """Framework-agnostic (Flower / PyTorch / JAX) poison-resistant DP-FedAvg round aggregator."""

    def __init__(
        self,
        client: CleanRoomClient,
        clip_bound: int = 5000,
        scale: float = 1000.0,
        epsilon_per_round: float = 1.0,
        delta_per_round: float = 1e-5,
    ) -> None:
        self.client = client
        self.clip_bound = clip_bound
        self.scale = scale
        self.epsilon_per_round = epsilon_per_round
        self.delta_per_round = delta_per_round

    def aggregate_round(
        self, client_vectors: Sequence[Sequence[float]]
    ) -> Tuple[List[float], Dict[str, Any]]:
        """Execute one encrypted, $L_\\infty$-clipped, DP-governed federated averaging round.

        Returns `(dp_mean_vector, signed_pq_receipt)`.
        """
        receipt = self.client.query_federated_clipped_avg(
            client_updates=client_vectors,
            clip_bound=self.clip_bound,
            scale=self.scale,
            epsilon=self.epsilon_per_round,
            delta=self.delta_per_round,
        )
        mean_vec = receipt["result_json"]["dp_mean_vector"]
        return mean_vec, receipt
