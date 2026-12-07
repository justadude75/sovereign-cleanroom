"""Zero-dependency ctypes bindings for Sovereign Mesh's `mesh_edge` C-ABI library."""

from __future__ import annotations

import base64
import ctypes
import os
import platform
import socket
from pathlib import Path
from typing import List, Sequence, Union

LORA_SF12_MTU = 51
PASTA_WIRE_BYTES = 48
UDP_PASTA_BYTES = 66
PASTA_BRANCH = 16
SMESH_OK = 0


def _default_lib_name() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "mesh_edge.dll"
    if sys_name == "darwin":
        return "libmesh_edge.dylib"
    return "libmesh_edge.so"


class EdgeLibrary:
    """Thin ctypes wrapper over `mesh_edge.dll` / `libmesh_edge.so` / `libmesh_edge.dylib`."""

    def __init__(self, library_path: Union[str, Path, None] = None) -> None:
        if library_path is None:
            env_path = os.environ.get("SMESH_EDGE_LIB")
            if env_path:
                library_path = Path(env_path)
            else:
                here = Path(__file__).resolve().parent
                candidates = [
                    here.parent.parent / "lib" / _default_lib_name(),
                    here.parent / _default_lib_name(),
                    Path(_default_lib_name()),
                ]
                library_path = next((c for c in candidates if c.exists()), candidates[-1])
        self._lib = ctypes.CDLL(str(library_path))
        self._bind_signatures()
        abi = self._lib.smesh_edge_abi_version()
        if abi != 1:
            raise RuntimeError(f"Unsupported mesh_edge ABI version: {abi}")

    def _bind_signatures(self) -> None:
        u8_p = ctypes.POINTER(ctypes.c_uint8)
        u64_p = ctypes.POINTER(ctypes.c_uint64)
        sz_p = ctypes.POINTER(ctypes.c_size_t)

        self._lib.smesh_edge_abi_version.argtypes = []
        self._lib.smesh_edge_abi_version.restype = ctypes.c_uint32

        self._lib.smesh_tenant_tag.argtypes = [u8_p, ctypes.c_size_t, u8_p]
        self._lib.smesh_tenant_tag.restype = ctypes.c_int32

        self._lib.smesh_track1_emit_packet.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            u8_p,
            u8_p,
            u8_p,
            u8_p,
            ctypes.c_size_t,
            sz_p,
        ]
        self._lib.smesh_track1_emit_packet.restype = ctypes.c_int32

        self._lib.smesh_track2_emit_48b.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            u64_p,
            u64_p,
            u8_p,
            u8_p,
            u8_p,
        ]
        self._lib.smesh_track2_emit_48b.restype = ctypes.c_int32

        self._lib.smesh_udp_frame_pasta.argtypes = [u8_p, u8_p, u8_p]
        self._lib.smesh_udp_frame_pasta.restype = ctypes.c_int32

        self._lib.smesh_schc_tile_count.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        self._lib.smesh_schc_tile_count.restype = ctypes.c_int32

        self._lib.smesh_schc_fragment_tile.argtypes = [
            ctypes.c_uint8,
            ctypes.c_uint8,
            u8_p,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_uint8,
            u8_p,
            ctypes.c_size_t,
            sz_p,
        ]
        self._lib.smesh_schc_fragment_tile.restype = ctypes.c_int32

    @staticmethod
    def _u8_buf(data: bytes) -> ctypes.Array:
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    def tenant_tag(self, tenant_id: str) -> bytes:
        raw = tenant_id.encode("utf-8")
        out = (ctypes.c_uint8 * 16)()
        rc = self._lib.smesh_tenant_tag(self._u8_buf(raw), len(raw), out)
        if rc != SMESH_OK:
            raise ValueError(f"smesh_tenant_tag failed: {rc}")
        return bytes(out)

    def emit_track1_packet(
        self,
        deployment_tag: int,
        epoch: int,
        source_id: int,
        counter: int,
        reading: int,
        aead_key: bytes,
        signing_seed: bytes,
        nonce: bytes,
    ) -> bytes:
        if len(aead_key) != 16 or len(signing_seed) != 32 or len(nonce) != 16:
            raise ValueError("aead_key must be 16B, signing_seed 32B, nonce 16B")
        out = (ctypes.c_uint8 * 256)()
        out_len = ctypes.c_size_t(0)
        rc = self._lib.smesh_track1_emit_packet(
            deployment_tag,
            epoch,
            source_id,
            counter,
            reading,
            self._u8_buf(aead_key),
            self._u8_buf(signing_seed),
            self._u8_buf(nonce),
            out,
            256,
            ctypes.byref(out_len),
        )
        if rc != SMESH_OK:
            raise ValueError(f"smesh_track1_emit_packet failed: {rc}")
        return bytes(out[: out_len.value])

    def emit_track2_48b(
        self,
        deployment_tag: int,
        epoch: int,
        source_id: int,
        counter: int,
        reading: int,
        key_l: Sequence[int],
        key_r: Sequence[int],
        auth_key: bytes,
        nonce: bytes,
    ) -> bytes:
        if len(key_l) != PASTA_BRANCH or len(key_r) != PASTA_BRANCH:
            raise ValueError(f"key_l and key_r must have {PASTA_BRANCH} integers")
        if len(auth_key) != 32 or len(nonce) != 16:
            raise ValueError("auth_key must be 32B and nonce 16B")
        kl_arr = (ctypes.c_uint64 * PASTA_BRANCH)(*key_l)
        kr_arr = (ctypes.c_uint64 * PASTA_BRANCH)(*key_r)
        out = (ctypes.c_uint8 * PASTA_WIRE_BYTES)()
        rc = self._lib.smesh_track2_emit_48b(
            deployment_tag,
            epoch,
            source_id,
            counter,
            reading,
            kl_arr,
            kr_arr,
            self._u8_buf(auth_key),
            self._u8_buf(nonce),
            out,
        )
        if rc != SMESH_OK:
            raise ValueError(f"smesh_track2_emit_48b failed: {rc}")
        return bytes(out)

    def udp_frame_pasta(self, tenant_id: str, wire_48b: bytes) -> bytes:
        if len(wire_48b) != PASTA_WIRE_BYTES:
            raise ValueError("wire_48b must be 48 bytes")
        tag = self.tenant_tag(tenant_id)
        out = (ctypes.c_uint8 * UDP_PASTA_BYTES)()
        rc = self._lib.smesh_udp_frame_pasta(self._u8_buf(tag), self._u8_buf(wire_48b), out)
        if rc != SMESH_OK:
            raise ValueError(f"smesh_udp_frame_pasta failed: {rc}")
        return bytes(out)

    def schc_fragment_tiles(
        self, payload: bytes, rule_id: int = 1, dtag: int = 1, mtu: int = LORA_SF12_MTU
    ) -> List[bytes]:
        count = self._lib.smesh_schc_tile_count(len(payload), mtu)
        if count <= 0:
            raise ValueError(f"smesh_schc_tile_count failed: {count}")
        pbuf = self._u8_buf(payload)
        tiles: List[bytes] = []
        for idx in range(count):
            tbuf = (ctypes.c_uint8 * 128)()
            tlen = ctypes.c_size_t(0)
            rc = self._lib.smesh_schc_fragment_tile(
                rule_id, dtag, pbuf, len(payload), mtu, idx, tbuf, 128, ctypes.byref(tlen)
            )
            if rc != SMESH_OK:
                raise ValueError(f"smesh_schc_fragment_tile({idx}) failed: {rc}")
            tiles.append(bytes(tbuf[: tlen.value]))
        return tiles

    def send_udp_schc_track1(
        self, host: str, port: int, tenant_id: str, packet_bytes: bytes, dtag: int = 1
    ) -> int:
        tag = self.tenant_tag(tenant_id)
        tiles = self.schc_fragment_tiles(packet_bytes, dtag=dtag)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for tile in tiles:
                sock.sendto(b"S1" + tag + tile, (host, port))
        return len(tiles)

    @staticmethod
    def to_b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")
