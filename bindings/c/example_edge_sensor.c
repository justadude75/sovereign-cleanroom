/*
 * Sovereign Mesh C11 Edge Sensor Example
 *
 * Demonstrates linking against `mesh_edge` via `sovereign_mesh_edge.h` to emit:
 *   1. Track 1 Ascon-AEAD128 + Ed25519 packets fragmented into 51-byte LoRa SF12 SCHC tiles
 *   2. Track 2 48-byte PASTA-3 packets framed into 66-byte raw UDP gateway datagrams
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "sovereign_mesh_edge.h"

int main(void) {
    uint32_t abi = smesh_edge_abi_version();
    if (abi != SMESH_EDGE_ABI_VERSION) {
        fprintf(stderr, "ABI mismatch: got %u expected %u\n", abi, SMESH_EDGE_ABI_VERSION);
        return 1;
    }

    const char *tenant = "clinical-trial-a";
    uint8_t tenant_tag[16];
    if (smesh_tenant_tag((const uint8_t *)tenant, strlen(tenant), tenant_tag) != SMESH_OK) {
        fprintf(stderr, "smesh_tenant_tag failed\n");
        return 2;
    }

    /* 1. Track 1 NIST SP 800-232 Ascon-AEAD128 + Ed25519 packet + 51 B LoRa SF12 SCHC tiles */
    uint8_t aead_key[16];
    uint8_t sign_seed[32];
    uint8_t nonce[16];
    memset(aead_key, 0x11, sizeof(aead_key));
    memset(sign_seed, 0x22, sizeof(sign_seed));
    memset(nonce, 0x44, sizeof(nonce));

    uint8_t t1_buf[256];
    size_t t1_len = 0;
    int32_t rc = smesh_track1_emit_packet(
        0x534f564552454947ULL, 1, 7, 1, 4200,
        aead_key, sign_seed, nonce,
        t1_buf, sizeof(t1_buf), &t1_len
    );
    if (rc != SMESH_OK || t1_len == 0) {
        fprintf(stderr, "smesh_track1_emit_packet failed: %d\n", rc);
        return 3;
    }

    int32_t tile_count = smesh_schc_tile_count(t1_len, SMESH_LORA_SF12_MTU);
    if (tile_count < 2) {
        fprintf(stderr, "unexpected SCHC tile count: %d\n", tile_count);
        return 4;
    }
    uint8_t tile_buf[128];
    size_t tile_len = 0;
    rc = smesh_schc_fragment_tile(1, 3, t1_buf, t1_len, SMESH_LORA_SF12_MTU, 0, tile_buf, sizeof(tile_buf), &tile_len);
    if (rc != SMESH_OK || tile_len == 0) {
        fprintf(stderr, "smesh_schc_fragment_tile failed: %d\n", rc);
        return 5;
    }

    /* 2. Track 2 48-byte PASTA-3 wire frame + 66-byte raw UDP gateway datagram */
    uint64_t key_l[SMESH_PASTA_BRANCH];
    uint64_t key_r[SMESH_PASTA_BRANCH];
    uint8_t auth_key[32];
    for (int i = 0; i < SMESH_PASTA_BRANCH; ++i) {
        key_l[i] = 3;
        key_r[i] = 5;
    }
    memset(auth_key, 0x33, sizeof(auth_key));

    uint8_t wire48[SMESH_PASTA_WIRE_BYTES];
    rc = smesh_track2_emit_48b(
        0x534f564552454947ULL, 1, 7, 1, 150,
        key_l, key_r, auth_key, nonce, wire48
    );
    if (rc != SMESH_OK) {
        fprintf(stderr, "smesh_track2_emit_48b failed: %d\n", rc);
        return 6;
    }

    uint8_t udp66[SMESH_UDP_PASTA_BYTES];
    rc = smesh_udp_frame_pasta(tenant_tag, wire48, udp66);
    if (rc != SMESH_OK || udp66[0] != 'P' || udp66[1] != '2') {
        fprintf(stderr, "smesh_udp_frame_pasta failed: %d\n", rc);
        return 7;
    }

    printf("C11 Edge SDK OK: abi=%u t1_bytes=%zu schc_tiles=%d tile0_bytes=%zu t2_wire=48 udp_frame=66\n",
           abi, t1_len, tile_count, tile_len);
    return 0;
}
