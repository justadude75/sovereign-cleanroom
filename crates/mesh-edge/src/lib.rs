//! `mesh-edge` — Tier-0 Constrained Edge Device / LoRaWAN SDK.
//!
//! Provides zero-bloat telemetry emission for embedded sensors and remote gateways:
//! - **Track 1 Edge Emitter:** Exact NIST SP 800-232 Ascon-AEAD128 + Ed25519 `SourcePacket`
//!   (`<= 124 B`, fits inside a single LoRaWAN SF7 `222 B` MTU frame!).
//! - **Track 2 PASTA-3 Edge Emitter:** Pure symmetric full 4-round PASTA-3 + BLAKE3 MAC
//!   `PastaEdgePacket` (`48 B` fixed binary wire size — fits inside even worst-case LoRa SF12 `51 B` MTU!).
//! - **RFC 9011 SCHC Tile Fragmentation:** Deterministic LoRaWAN tile splitting & reassembly
//!   with CRC/BLAKE3 integrity check for any payload exceeding a link MTU (e.g., 51 B SF12).

pub mod ffi;

use anyhow::Result;
use base64::Engine;
use mesh_proto::{
    EnrolledSourceSecret, MAX_EDGE_PACKET_BYTES, MAX_READING_VALUE, PASTA_BRANCH, PASTA_T,
    PastaEdgePacket, SourcePacket, pasta3_keystream_plain,
};
use rand::Rng;
use serde::{Deserialize, Serialize};

/// Track 1 Tier-0 edge sensor identity (NIST SP 800-232 Ascon-AEAD128 + Ed25519).
pub struct Track1EdgeSensor {
    pub deployment_tag: u64,
    pub epoch: u32,
    pub secret: EnrolledSourceSecret,
}

impl Track1EdgeSensor {
    pub fn emit(&self, counter: u32, reading: u64) -> Result<SourcePacket> {
        anyhow::ensure!(
            reading <= MAX_READING_VALUE,
            "reading {reading} exceeds 24-bit bound"
        );
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let pkt = self
            .secret
            .emit_packet(self.deployment_tag, self.epoch, counter, reading, nonce);
        anyhow::ensure!(
            pkt.wire_len() <= MAX_EDGE_PACKET_BYTES,
            "Track 1 packet {} B exceeds LoRa SF7 MTU {} B",
            pkt.wire_len(),
            MAX_EDGE_PACKET_BYTES
        );
        Ok(pkt)
    }

    /// Emit a Track 1 packet encoded as Base64 ready for `POST /api/v1/tenants/{tid}/ingest/track1`.
    pub fn emit_rest_b64(&self, counter: u32, reading: u64) -> Result<String> {
        let pkt = self.emit(counter, reading)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(bincode::serialize(&pkt)?))
    }
}

/// Track 2 Tier-0 edge sensor identity (ultra-compact 48-byte PASTA-3, LoRa SF12 compatible!).
pub struct Track2PastaSensor {
    pub deployment_tag: u64,
    pub epoch: u32,
    pub source_id: u32,
    pub key_l: [u64; PASTA_BRANCH],
    pub key_r: [u64; PASTA_BRANCH],
    pub auth_key: [u8; 32],
}

impl Track2PastaSensor {
    pub fn emit(&self, counter: u32, reading: u64, nonce: [u8; 16]) -> Result<PastaEdgePacket> {
        anyhow::ensure!(reading < PASTA_T, "reading {reading} >= PASTA_T ({PASTA_T})");
        let ks = pasta3_keystream_plain(&self.key_l, &self.key_r, &nonce);
        let sym_ct = ((reading + ks[0]) % PASTA_T) as u32;
        let mac = PastaEdgePacket::compute_mac(
            &self.auth_key,
            self.deployment_tag,
            self.source_id,
            self.epoch,
            counter,
            &nonce,
            sym_ct,
        );
        Ok(PastaEdgePacket {
            source_id: self.source_id,
            epoch: self.epoch,
            counter,
            nonce,
            sym_ct,
            mac,
        })
    }

    pub fn encode_wire_48b(pkt: &PastaEdgePacket) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..4].copy_from_slice(&pkt.source_id.to_le_bytes());
        out[4..8].copy_from_slice(&pkt.epoch.to_le_bytes());
        out[8..12].copy_from_slice(&pkt.counter.to_le_bytes());
        out[12..28].copy_from_slice(&pkt.nonce);
        out[28..32].copy_from_slice(&pkt.sym_ct.to_le_bytes());
        out[32..48].copy_from_slice(&pkt.mac);
        out
    }

    pub fn decode_wire_48b(raw: &[u8; 48]) -> PastaEdgePacket {
        PastaEdgePacket {
            source_id: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            epoch: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            counter: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            nonce: raw[12..28].try_into().unwrap(),
            sym_ct: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
            mac: raw[32..48].try_into().unwrap(),
        }
    }

    /// Emit a 48-byte Track 2 frame encoded as Base64 for `POST /api/v1/tenants/{tid}/ingest/track2`.
    pub fn emit_rest_b64(&self, counter: u32, reading: u64, nonce: [u8; 16]) -> Result<String> {
        let pkt = self.emit(counter, reading, nonce)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(Self::encode_wire_48b(&pkt)))
    }
}

// ---------------------------------------------------------------------------
// RFC 9011 SCHC-Inspired LoRaWAN Tile Fragmentation (for SF12 51-byte MTU)
// ---------------------------------------------------------------------------

pub const LORA_SF12_MTU: usize = 51;
const SCHC_HDR_BYTES: usize = 6; // rule_id(1) + dtag(1) + tile_idx(1) + total_tiles(1) + mic16(2)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchcTile {
    pub rule_id: u8,
    pub dtag: u8,
    pub tile_idx: u8,
    pub total_tiles: u8,
    pub mic16: [u8; 2],
    pub data: Vec<u8>,
}

/// Split an arbitrary edge payload (e.g. 124 B Track 1 packet) into `<= mtu` RFC 9011 SCHC tiles.
pub fn schc_fragment(rule_id: u8, dtag: u8, payload: &[u8], mtu: usize) -> Result<Vec<SchcTile>> {
    anyhow::ensure!(mtu > SCHC_HDR_BYTES + 4, "MTU too small for SCHC header");
    let chunk_max = mtu - SCHC_HDR_BYTES;
    let total_tiles = payload.len().div_ceil(chunk_max).max(1);
    anyhow::ensure!(total_tiles <= 255, "payload exceeds 255 SCHC tiles");
    let digest = blake3::hash(payload);
    let mic16 = [digest.as_bytes()[0], digest.as_bytes()[1]];

    let mut tiles = Vec::with_capacity(total_tiles);
    for (idx, chunk) in payload.chunks(chunk_max).enumerate() {
        tiles.push(SchcTile {
            rule_id,
            dtag,
            tile_idx: idx as u8,
            total_tiles: total_tiles as u8,
            mic16,
            data: chunk.to_vec(),
        });
    }
    Ok(tiles)
}

/// Reassemble out-of-order SCHC tiles and verify the 16-bit MIC integrity tag.
pub fn schc_reassemble(tiles: &[SchcTile]) -> Result<Vec<u8>> {
    anyhow::ensure!(!tiles.is_empty(), "empty SCHC tile set");
    let rule_id = tiles[0].rule_id;
    let dtag = tiles[0].dtag;
    let total = tiles[0].total_tiles as usize;
    let mic16 = tiles[0].mic16;
    anyhow::ensure!(tiles.len() == total, "incomplete SCHC tiles: got {} expected {total}", tiles.len());

    let mut slots: Vec<Option<&[u8]>> = vec![None; total];
    for t in tiles {
        anyhow::ensure!(t.rule_id == rule_id && t.dtag == dtag && t.mic16 == mic16, "SCHC header mismatch");
        let idx = t.tile_idx as usize;
        anyhow::ensure!(idx < total && slots[idx].is_none(), "invalid/duplicate SCHC tile {idx}");
        slots[idx] = Some(&t.data);
    }
    let mut out = Vec::new();
    for s in slots {
        out.extend_from_slice(s.unwrap());
    }
    let digest = blake3::hash(&out);
    anyhow::ensure!(
        digest.as_bytes()[0] == mic16[0] && digest.as_bytes()[1] == mic16[1],
        "SCHC MIC verification failed"
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track1_ascon_schc_sf12_and_track2_pasta_48b_wire_check() {
        let t1 = Track1EdgeSensor {
            deployment_tag: 0x534f_5645_5245_4947,
            epoch: 1,
            secret: EnrolledSourceSecret {
                source_id: 7,
                aead_key: [0x11; 16],
                signing_seed: [0x22; 32],
            },
        };
        let pkt = t1.emit(1, 4200).unwrap();
        assert!(pkt.wire_len() <= 222);

        // Fragment 124 B packet into 51-byte LoRa SF12 SCHC tiles, reorder, and reassemble!
        let raw = bincode::serialize(&pkt).unwrap();
        let mut tiles = schc_fragment(1, 3, &raw, LORA_SF12_MTU).unwrap();
        for tile in &tiles {
            assert!(tile.data.len() + SCHC_HDR_BYTES <= LORA_SF12_MTU);
        }
        tiles.reverse();
        let recovered = schc_reassemble(&tiles).unwrap();
        let pkt2: SourcePacket = bincode::deserialize(&recovered).unwrap();
        assert_eq!(pkt, pkt2);

        // Track 2 PASTA-3 compact 48-byte wire format (fits inside single SF12 51 B frame!)
        let t2 = Track2PastaSensor {
            deployment_tag: 0x534f_5645_5245_4947,
            epoch: 1,
            source_id: 7,
            key_l: [3u64; PASTA_BRANCH],
            key_r: [5u64; PASTA_BRANCH],
            auth_key: [0x33; 32],
        };
        let p2 = t2.emit(1, 150, [0x99; 16]).unwrap();
        assert_eq!(p2.wire_len(), 48);
        assert!(p2.wire_len() <= LORA_SF12_MTU);
        let wire = Track2PastaSensor::encode_wire_48b(&p2);
        assert_eq!(Track2PastaSensor::decode_wire_48b(&wire), p2);
    }

    #[test]
    fn c_abi_ffi_parity_and_udp_schc_framing() {
        assert_eq!(ffi::smesh_edge_abi_version(), ffi::SMESH_EDGE_ABI_VERSION);
        let tag_in = b"clinical-trial-a";
        let mut tag_out = [0u8; 16];
        assert_eq!(
            unsafe { ffi::smesh_tenant_tag(tag_in.as_ptr(), tag_in.len(), tag_out.as_mut_ptr()) },
            ffi::SMESH_OK
        );
        assert_eq!(&tag_out[..], &blake3::hash(tag_in).as_bytes()[0..16]);

        // Track 1 C-FFI packet + SCHC tile fragmentation
        let mut buf = [0u8; 256];
        let mut out_len = 0usize;
        let aead_key = [0x11u8; 16];
        let sign_seed = [0x22u8; 32];
        let nonce = [0x44u8; 16];
        assert_eq!(
            unsafe {
                ffi::smesh_track1_emit_packet(
                    0x534f_5645_5245_4947,
                    1,
                    7,
                    1,
                    4200,
                    aead_key.as_ptr(),
                    sign_seed.as_ptr(),
                    nonce.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut out_len,
                )
            },
            ffi::SMESH_OK
        );
        let tile_cnt = ffi::smesh_schc_tile_count(out_len, LORA_SF12_MTU);
        assert!(tile_cnt >= 2);
        let mut tiles = Vec::new();
        for idx in 0..tile_cnt as u8 {
            let mut tbuf = [0u8; 128];
            let mut tlen = 0usize;
            assert_eq!(
                unsafe {
                    ffi::smesh_schc_fragment_tile(
                        1,
                        9,
                        buf.as_ptr(),
                        out_len,
                        LORA_SF12_MTU,
                        idx,
                        tbuf.as_mut_ptr(),
                        tbuf.len(),
                        &mut tlen,
                    )
                },
                ffi::SMESH_OK
            );
            tiles.push(bincode::deserialize::<SchcTile>(&tbuf[..tlen]).unwrap());
        }
        assert_eq!(schc_reassemble(&tiles).unwrap(), &buf[..out_len]);

        // Track 2 C-FFI 48B wire parity + 66B UDP datagram framing
        let kl = [3u64; PASTA_BRANCH];
        let kr = [5u64; PASTA_BRANCH];
        let ak = [0x33u8; 32];
        let mut wire_ffi = [0u8; 48];
        assert_eq!(
            unsafe {
                ffi::smesh_track2_emit_48b(
                    0x534f_5645_5245_4947,
                    1,
                    7,
                    1,
                    150,
                    kl.as_ptr(),
                    kr.as_ptr(),
                    ak.as_ptr(),
                    [0x99u8; 16].as_ptr(),
                    wire_ffi.as_mut_ptr(),
                )
            },
            ffi::SMESH_OK
        );
        let t2 = Track2PastaSensor {
            deployment_tag: 0x534f_5645_5245_4947,
            epoch: 1,
            source_id: 7,
            key_l: kl,
            key_r: kr,
            auth_key: ak,
        };
        let wire_rs = Track2PastaSensor::encode_wire_48b(&t2.emit(1, 150, [0x99u8; 16]).unwrap());
        assert_eq!(wire_ffi, wire_rs);

        let mut udp66 = [0u8; 66];
        assert_eq!(
            unsafe {
                ffi::smesh_udp_frame_pasta(tag_out.as_ptr(), wire_ffi.as_ptr(), udp66.as_mut_ptr())
            },
            ffi::SMESH_OK
        );
        assert_eq!(&udp66[0..2], b"P2");
        assert_eq!(&udp66[2..18], &tag_out);
        assert_eq!(&udp66[18..66], &wire_ffi);
    }
}
