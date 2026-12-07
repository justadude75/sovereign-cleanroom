# syntax=docker/dockerfile:1
FROM rust:1.96-slim-bookworm AS builder

WORKDIR /src
COPY . .
RUN cargo build --release --bin sovereign-mesh -p mesh-service -p mesh-edge

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --create-home smesh
USER smesh
WORKDIR /app

COPY --from=builder /src/target/release/sovereign-mesh /usr/local/bin/sovereign-mesh
COPY --from=builder /src/target/release/libmesh_edge.so /usr/local/lib/libmesh_edge.so
COPY crates/mesh-edge/include/sovereign_mesh_edge.h /usr/local/include/sovereign_mesh_edge.h
COPY deploy/sovereign-mesh.toml /app/sovereign-mesh.toml
COPY licenses/ /app/licenses/

# Internal Hybrid-PQ mTLS roles (28442-28453), Prometheus metrics (28090), REST Clean Room (28080), UDP LoRa/SCHC (28081/udp)
EXPOSE 28442 28443 28444 28445 28451 28080 28081/udp 28090
VOLUME ["/app/data"]
ENTRYPOINT ["/usr/local/bin/sovereign-mesh"]
CMD ["serve", "--config", "/app/sovereign-mesh.toml", "--role", "all"]
