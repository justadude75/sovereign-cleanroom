/*
 * Sovereign Mesh — Portable C99/C11 Edge SDK Header (`mesh-edge`)
 *
 * Links against `mesh_edge.lib` / `mesh_edge.dll` (Windows) or `libmesh_edge.a` / `libmesh_edge.so` (Linux/macOS).
 * Suitable for C/C++ gateways, Python ctypes, Go cgo, Swift/Kotlin mobile apps, and embedded Linux/RTOS nodes.
 */

#ifndef SOVEREIGN_MESH_EDGE_H
#define SOVEREIGN_MESH_EDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SMESH_EDGE_ABI_VERSION 1u
#define SMESH_LORA_SF12_MTU    51u
#define SMESH_PASTA_WIRE_BYTES 48u
#define SMESH_UDP_PASTA_BYTES  66u
#define SMESH_PASTA_BRANCH     16u

#define SMESH_OK               0
#define SMESH_ERR_NULL        -1
#define SMESH_ERR_RANGE       -2
#define SMESH_ERR_BUFFER      -3
#define SMESH_ERR_INVALID     -4

uint32_t smesh_edge_abi_version(void);

int32_t smesh_tenant_tag(
    const uint8_t *tenant_id_ptr,
    size_t         tenant_id_len,
    uint8_t        out_tag_16[16]
);

int32_t smesh_track1_emit_packet(
    uint64_t       deployment_tag,
    uint32_t       epoch,
    uint32_t       source_id,
    uint32_t       counter,
    uint64_t       reading,
    const uint8_t  aead_key_16[16],
    const uint8_t  signing_seed_32[32],
    const uint8_t  nonce_16[16],
    uint8_t       *out_buf,
    size_t         out_cap,
    size_t        *out_len
);

int32_t smesh_track2_emit_48b(
    uint64_t       deployment_tag,
    uint32_t       epoch,
    uint32_t       source_id,
    uint32_t       counter,
    uint64_t       reading,
    const uint64_t key_l_16[16],
    const uint64_t key_r_16[16],
    const uint8_t  auth_key_32[32],
    const uint8_t  nonce_16[16],
    uint8_t        out_wire_48[48]
);

int32_t smesh_udp_frame_pasta(
    const uint8_t tenant_tag_16[16],
    const uint8_t wire_48[48],
    uint8_t       out_udp_66[66]
);

int32_t smesh_schc_tile_count(size_t payload_len, size_t mtu);

int32_t smesh_schc_fragment_tile(
    uint8_t        rule_id,
    uint8_t        dtag,
    const uint8_t *payload_ptr,
    size_t         payload_len,
    size_t         mtu,
    uint8_t        tile_idx,
    uint8_t       *out_buf,
    size_t         out_cap,
    size_t        *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* SOVEREIGN_MESH_EDGE_H */
