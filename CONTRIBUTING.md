# Contributing to Sovereign Clean Room

We welcome pull requests, security reviews, benchmark improvements, and OpenTelemetry / Envoy / Kubernetes integrations.

## Development Workflow

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo build --release --workspace
cargo test --release --workspace
./target/release/sovereign-mesh verify-ops
```

## Licensing of Contributions

- Contributions to `crates/mesh-proto`, `crates/mesh-edge`, and `bindings/` are licensed under `MIT OR Apache-2.0`.
- Contributions to `crates/mesh-fhe`, `crates/mesh-zk`, `crates/mesh-store`, `crates/mesh-sdk`, `crates/mesh-service`, and `deploy/` are licensed under `BSL 1.1` (converting to `Apache-2.0` on `2030-12-07`).
