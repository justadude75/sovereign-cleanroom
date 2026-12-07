//! Stable C-ABI FFI surface for `mesh-edge` (C/C++, Python ctypes, Go cgo, Swift/Kotlin, MCU).
//!
//! All functions return `SMESH_OK (0)` on success or a negative error code (`SMESH_ERR_*`).
//! Caller owns all output buffers; zero heap pointers cross the FFI boundary.

use crate::{Track2PastaSensor, schc_fragment};
use mesh_proto::{PASTA_BRANCH, PASTA_T};
use mesh_proto::{EnrolledSourceSecret, MAX_READING_VALUE};

pub const SMESH_EDGE_ABI_VERSION: u32 = 1;

pub const SMESH_OK: i32 = 0;
pub const SMESH_ERR_NULL: i32 = -1;
pub const SMESH_ERR_RANGE: i32 = -2;
pub const SMESH_ERR_BUFFER: i32 = -3;
pub const SMESH_ERR_INVALID: i32 = -4;

#[unsafe(no_mangle)]
pub extern "C" fn smesh_edge_abi_version() -> u32 {
    SMESH_EDGE_ABI_VERSION
}

/// Compute the 16-byte BLAKE3 tenant routing tag used in raw UDP `b"S1"` / `b"P2"` datagrams.
///
/// # Safety
/// `tenant_id_ptr` must be valid for `tenant_id_len` bytes, and `out_tag_16` for 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smesh_tenant_tag(
    tenant_id_ptr: *const u8,
    tenant_id_len: usize,
    out_tag_16: *mut u8,
) -> i32 {
    if tenant_id_ptr.is_null() || out_tag_16.is_null() {
        return SMESH_ERR_NULL;
    }
    let tid = unsafe { core::slice::from_raw_parts(tenant_id_ptr, tenant_id_len) };
    let hash = blake3::hash(tid);
    let out = unsafe { core::slice::from_raw_parts_mut(out_tag_16, 16) };
    out.copy_from_slice(&hash.as_bytes()[0..16]);
    SMESH_OK
}

/// Emit a serialized Track 1 `SourcePacket` (NIST SP 800-232 Ascon-AEAD128 + Ed25519).
///
/// # Safety
/// Pointer arguments must satisfy their documented fixed sizes (`aead_key_16`: 16 B,
/// `signing_seed_32`: 32 B, `nonce_16`: 16 B, `out_buf`: `out_cap` B, `out_len`: non-null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smesh_track1_emit_packet(
    deployment_tag: u64,
    epoch: u32,
    source_id: u32,
    counter: u32,
    reading: u64,
    aead_key_16: *const u8,
    signing_seed_32: *const u8,
    nonce_16: *const u8,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if aead_key_16.is_null()
        || signing_seed_32.is_null()
        || nonce_16.is_null()
        || out_buf.is_null()
        || out_len.is_null()
    {
        return SMESH_ERR_NULL;
    }
    if reading > MAX_READING_VALUE {
        return SMESH_ERR_RANGE;
    }
    let mut aead_key = [0u8; 16];
    let mut signing_seed = [0u8; 32];
    let mut nonce = [0u8; 16];
    aead_key.copy_from_slice(unsafe { core::slice::from_raw_parts(aead_key_16, 16) });
    signing_seed.copy_from_slice(unsafe { core::slice::from_raw_parts(signing_seed_32, 32) });
    nonce.copy_from_slice(unsafe { core::slice::from_raw_parts(nonce_16, 16) });

    let sec = EnrolledSourceSecret {
        source_id,
        aead_key,
        signing_seed,
    };
    let pkt = sec.emit_packet(deployment_tag, epoch, counter, reading, nonce);
    let Ok(bytes) = bincode::serialize(&pkt) else {
        return SMESH_ERR_INVALID;
    };
    if bytes.len() > out_cap {
        return SMESH_ERR_BUFFER;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(out_buf, bytes.len()) };
    out.copy_from_slice(&bytes);
    unsafe { *out_len = bytes.len() };
    SMESH_OK
}

/// Emit a fixed **48-byte** Track 2 PASTA-3 `PastaEdgePacket` wire frame (fits inside 1 LoRa SF12 MTU!).
///
/// # Safety
/// `key_l_16` and `key_r_16` must point to 16 `u64` words each, `auth_key_32` to 32 B,
/// `nonce_16` to 16 B, and `out_wire_48` to 48 B.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smesh_track2_emit_48b(
    deployment_tag: u64,
    epoch: u32,
    source_id: u32,
    counter: u32,
    reading: u64,
    key_l_16: *const u64,
    key_r_16: *const u64,
    auth_key_32: *const u8,
    nonce_16: *const u8,
    out_wire_48: *mut u8,
) -> i32 {
    if key_l_16.is_null()
        || key_r_16.is_null()
        || auth_key_32.is_null()
        || nonce_16.is_null()
        || out_wire_48.is_null()
    {
        return SMESH_ERR_NULL;
    }
    if reading >= PASTA_T {
        return SMESH_ERR_RANGE;
    }
    let mut key_l = [0u64; PASTA_BRANCH];
    let mut key_r = [0u64; PASTA_BRANCH];
    let mut auth_key = [0u8; 32];
    let mut nonce = [0u8; 16];
    key_l.copy_from_slice(unsafe { core::slice::from_raw_parts(key_l_16, PASTA_BRANCH) });
    key_r.copy_from_slice(unsafe { core::slice::from_raw_parts(key_r_16, PASTA_BRANCH) });
    auth_key.copy_from_slice(unsafe { core::slice::from_raw_parts(auth_key_32, 32) });
    nonce.copy_from_slice(unsafe { core::slice::from_raw_parts(nonce_16, 16) });

    let sensor = Track2PastaSensor {
        deployment_tag,
        epoch,
        source_id,
        key_l,
        key_r,
        auth_key,
    };
    let Ok(pkt) = sensor.emit(counter, reading, nonce) else {
        return SMESH_ERR_INVALID;
    };
    let wire = Track2PastaSensor::encode_wire_48b(&pkt);
    let out = unsafe { core::slice::from_raw_parts_mut(out_wire_48, 48) };
    out.copy_from_slice(&wire);
    SMESH_OK
}

/// Format a `66 B` raw UDP datagram (`b"P2" || tenant_tag[16] || wire_48`) for the Gateway UDP bridge.
///
/// # Safety
/// `tenant_tag_16` must be 16 B, `wire_48` must be 48 B, `out_udp_66` must be 66 B.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smesh_udp_frame_pasta(
    tenant_tag_16: *const u8,
    wire_48: *const u8,
    out_udp_66: *mut u8,
) -> i32 {
    if tenant_tag_16.is_null() || wire_48.is_null() || out_udp_66.is_null() {
        return SMESH_ERR_NULL;
    }
    let tag = unsafe { core::slice::from_raw_parts(tenant_tag_16, 16) };
    let wire = unsafe { core::slice::from_raw_parts(wire_48, 48) };
    let out = unsafe { core::slice::from_raw_parts_mut(out_udp_66, 66) };
    out[0..2].copy_from_slice(b"P2");
    out[2..18].copy_from_slice(tag);
    out[18..66].copy_from_slice(wire);
    SMESH_OK
}

/// Return how many RFC 9011 SCHC tiles are required for `payload_len` at `mtu` (or negative error).
#[unsafe(no_mangle)]
pub extern "C" fn smesh_schc_tile_count(payload_len: usize, mtu: usize) -> i32 {
    if mtu <= 10 {
        return SMESH_ERR_INVALID;
    }
    let chunk_max = mtu - 6;
    let total = payload_len.div_ceil(chunk_max).max(1);
    if total > 255 {
        return SMESH_ERR_RANGE;
    }
    total as i32
}

/// Serialize one RFC 9011 SCHC tile (`tile_idx`) of `payload` for LoRa SF12 / UDP `b"S1"` transmission.
///
/// # Safety
/// `payload_ptr` must be valid for `payload_len` bytes, `out_buf` for `out_cap` bytes, `out_len` non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn smesh_schc_fragment_tile(
    rule_id: u8,
    dtag: u8,
    payload_ptr: *const u8,
    payload_len: usize,
    mtu: usize,
    tile_idx: u8,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if payload_ptr.is_null() || out_buf.is_null() || out_len.is_null() {
        return SMESH_ERR_NULL;
    }
    let payload = unsafe { core::slice::from_raw_parts(payload_ptr, payload_len) };
    let Ok(tiles) = schc_fragment(rule_id, dtag, payload, mtu) else {
        return SMESH_ERR_INVALID;
    };
    let Some(tile) = tiles.get(tile_idx as usize) else {
        return SMESH_ERR_RANGE;
    };
    let Ok(encoded) = bincode::serialize(tile) else {
        return SMESH_ERR_INVALID;
    };
    if encoded.len() > out_cap {
        return SMESH_ERR_BUFFER;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(out_buf, encoded.len()) };
    out.copy_from_slice(&encoded);
    unsafe { *out_len = encoded.len() };
    SMESH_OK
}
