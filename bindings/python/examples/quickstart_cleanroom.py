"""Quickstart demonstrating Python Edge C-FFI emission + Enterprise Clean Room queries."""

import os
from sovereign_mesh import CleanRoomClient, EdgeLibrary


def main() -> None:
    edge = EdgeLibrary()
    tag = edge.tenant_tag("clinical-trial-a")
    t1 = edge.emit_track1_packet(
        deployment_tag=0x534F564552454947,
        epoch=1,
        source_id=0,
        counter=1,
        reading=4200,
        aead_key=b"\x11" * 16,
        signing_seed=b"\x22" * 32,
        nonce=b"\x44" * 16,
    )
    tiles = edge.schc_fragment_tiles(t1)
    t2 = edge.emit_track2_48b(
        deployment_tag=0x534F564552454947,
        epoch=1,
        source_id=0,
        counter=1,
        reading=150,
        key_l=[3] * 16,
        key_r=[5] * 16,
        auth_key=b"\x33" * 32,
        nonce=b"\x99" * 16,
    )
    udp66 = edge.udp_frame_pasta("clinical-trial-a", t2)
    print(
        f"Edge C-FFI OK: tenant_tag={tag.hex()} t1={len(t1)}B schc_tiles={len(tiles)} "
        f"t2={len(t2)}B udp_frame={len(udp66)}B"
    )

    gateway_url = os.environ.get("SMESH_GATEWAY_URL")
    if gateway_url:
        client = CleanRoomClient(
            base_url=gateway_url,
            tenant_id=os.environ.get("SMESH_TENANT_ID", "clinical-trial-a"),
            api_key=os.environ.get("SMESH_API_KEY", "smesh-clinical-a-dev-token"),
        )
        print("Clean Room Budget:", client.budget())


if __name__ == "__main__":
    main()
