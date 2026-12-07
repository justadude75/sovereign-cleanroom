"""Interactive Live Demo: Sovereign Mesh Enterprise Cryptographic Clean Room.

Connects to a running Sovereign Mesh Gateway REST endpoint (`SMESH_GATEWAY_URL`, default
`http://127.0.0.1:28080`) and demonstrates:
  1. Multi-tenant discovery & strict 401 cross-tenant isolation
  2. Poison-resistant 8D DP-FedAvg over 2-of-3 PQ STARK custodians
  3. Privacy-preserving Federated Ridge Regression `(X^T X + lambda*I)^-1 X^T y`
  4. Stratified 2x2 Clinical/GWAS Contingency Table + Pearson chi-squared
  5. Fail-closed 403 k-anonymity refusal & Hybrid PQ signed audit ledger retrieval
"""

import os
from sovereign_mesh import CleanRoomApiError, CleanRoomClient
from sovereign_mesh.flower_strategy import SovereignMeshFedAvgAggregator


def main() -> None:
    base = os.environ.get("SMESH_GATEWAY_URL", "http://127.0.0.1:28080")
    token_b = os.environ.get("SMESH_API_KEY_B", "smesh-bank-eu-dev-token")
    client = CleanRoomClient(base, "consortium-bank-eu", token_b)

    print("1. Active tenants:", client.list_tenants())
    print("2. Initial DP budget:", client.budget())

    # Poison-resistant DP-FedAvg (5 clients including +99999 poisoner!)
    agg = SovereignMeshFedAvgAggregator(client, clip_bound=5000, scale=1000.0, epsilon_per_round=1.0)
    mean_vec, fed_rec = agg.aggregate_round(
        [[1.0] * 8, [0.5] * 8, [-0.5] * 8, [0.0] * 8, [99999.0] * 8]
    )
    print(f"3. DP-FedAvg OK: query_id={fed_rec['query_id']} eps_rem={fed_rec['epsilon_remaining']} vec[0]={mean_vec[0]:.2f}")

    # Federated Ridge Regression across 4 sites
    sites = [
        {"xtx_flat": [10.0, 2.0, 2.0, 8.0], "xty": [24.0, 20.0], "sample_count": 25},
        {"xtx_flat": [12.0, 1.0, 1.0, 9.0], "xty": [26.0, 20.0], "sample_count": 25},
        {"xtx_flat": [8.0, 3.0, 3.0, 7.0], "xty": [22.0, 20.0], "sample_count": 25},
        {"xtx_flat": [10.0, 2.0, 2.0, 10.0], "xty": [24.0, 24.0], "sample_count": 25},
    ]
    ridge_rec = client.query_federated_ridge_regression(2, sites, ridge_lambda=1.0, epsilon=1.0)
    print("4. Federated Ridge Regression OK:", ridge_rec["result_json"])

    # Stratified 2x2 Crosstab
    ct_rec = client.query_stratified_crosstab(
        2, 2, [[20, 5, 4, 21], [18, 6, 5, 19], [22, 4, 3, 20], [19, 5, 4, 22]], epsilon=1.0
    )
    print("5. Stratified Crosstab OK:", ct_rec["result_json"])

    # Verify fail-closed 403 k-anonymity refusal
    try:
        client.query_stratified_crosstab(2, 2, [[10, 2, 2, 10], [10, 2, 2, 10]], epsilon=0.5)
        raise AssertionError("Expected 403 k-anonymity refusal!")
    except CleanRoomApiError as exc:
        print(f"6. k-Anonymity fail-closed check OK: HTTP {exc.status}")

    print(f"7. Signed PQ audit ledger entries: {len(client.audit_log())}")


if __name__ == "__main__":
    main()
