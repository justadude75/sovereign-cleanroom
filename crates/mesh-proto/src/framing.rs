//! Bounded authenticated 65,536-byte transport framing.
//!
//! Treats 65,536 bytes as a fixed transport cell unit:
//! - Small objects fit in 1 cell.
//! - Larger transparent PQ proof packages split cleanly into `<= MAX_FRAMES`
//!   authenticated 65,536-byte cells, binding frame index, total frame count,
//!   exact payload length, and complete-object BLAKE3 root in every header.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CELL_BYTES: usize = 65_536;
pub const CELL_HEADER_BYTES: usize = 64;
pub const CELL_PAYLOAD_CAPACITY: usize = CELL_BYTES - CELL_HEADER_BYTES;
pub const MAX_FRAMES: u16 = 32; // up to ~2 MiB bounded authenticated message
pub const FRAME_MAGIC: [u8; 4] = *b"SMF1";

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("payload exceeds maximum bounded frame capacity ({0} > {1})")]
    TooLarge(usize, usize),
    #[error("empty frame set")]
    Empty,
    #[error("invalid frame magic or length")]
    InvalidFrame,
    #[error("frame header mismatch (root, total_len, or frame_count)")]
    HeaderMismatch,
    #[error("duplicate or out-of-range frame index {0}")]
    BadIndex(u16),
    #[error("missing frame(s): expected {expected}, got {got}")]
    Incomplete { expected: u16, got: usize },
    #[error("reassembled payload BLAKE3 digest mismatch")]
    DigestMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CellFrame {
    pub magic: [u8; 4],
    pub frame_index: u16,
    pub frame_count: u16,
    pub payload_len: u32,
    pub total_len: u32,
    pub message_root: [u8; 32],
    pub frame_digest: [u8; 32],
    pub body: Vec<u8>,
}

/// Split an arbitrary message into fixed-size bounded authenticated `CellFrame`s
/// where each frame's body is at most `CELL_PAYLOAD_CAPACITY` (so serialized cell <= 65,536 B).
pub fn split_into_cells(payload: &[u8]) -> Result<Vec<CellFrame>, FrameError> {
    let max_bytes = (MAX_FRAMES as usize) * CELL_PAYLOAD_CAPACITY;
    if payload.len() > max_bytes {
        return Err(FrameError::TooLarge(payload.len(), max_bytes));
    }
    let message_root = *blake3::hash(payload).as_bytes();
    let total_len = payload.len() as u32;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(CELL_PAYLOAD_CAPACITY).collect()
    };
    let frame_count = chunks.len() as u16;
    let mut frames = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&FRAME_MAGIC);
        hasher.update(&(idx as u16).to_le_bytes());
        hasher.update(&frame_count.to_le_bytes());
        hasher.update(&(chunk.len() as u32).to_le_bytes());
        hasher.update(&total_len.to_le_bytes());
        hasher.update(&message_root);
        hasher.update(chunk);
        let frame_digest = *hasher.finalize().as_bytes();
        frames.push(CellFrame {
            magic: FRAME_MAGIC,
            frame_index: idx as u16,
            frame_count,
            payload_len: chunk.len() as u32,
            total_len,
            message_root,
            frame_digest,
            body: chunk.to_vec(),
        });
    }
    Ok(frames)
}

/// Reassemble and authenticate a slice of `CellFrame`s (order-independent, duplicate-safe).
pub fn reassemble_cells(frames: &[CellFrame]) -> Result<Vec<u8>, FrameError> {
    if frames.is_empty() {
        return Err(FrameError::Empty);
    }
    let first = &frames[0];
    if first.magic != FRAME_MAGIC || first.frame_count == 0 || first.frame_count > MAX_FRAMES {
        return Err(FrameError::InvalidFrame);
    }
    let count = first.frame_count;
    let total_len = first.total_len;
    let root = first.message_root;

    let mut ordered: Vec<Option<&[u8]>> = vec![None; count as usize];
    for f in frames {
        if f.magic != FRAME_MAGIC
            || f.frame_count != count
            || f.total_len != total_len
            || f.message_root != root
        {
            return Err(FrameError::HeaderMismatch);
        }
        if f.frame_index >= count
            || f.body.len() != f.payload_len as usize
            || f.body.len() > CELL_PAYLOAD_CAPACITY
        {
            return Err(FrameError::InvalidFrame);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(&f.magic);
        hasher.update(&f.frame_index.to_le_bytes());
        hasher.update(&f.frame_count.to_le_bytes());
        hasher.update(&f.payload_len.to_le_bytes());
        hasher.update(&f.total_len.to_le_bytes());
        hasher.update(&f.message_root);
        hasher.update(&f.body);
        if hasher.finalize().as_bytes() != &f.frame_digest {
            return Err(FrameError::InvalidFrame);
        }
        let slot = &mut ordered[f.frame_index as usize];
        if slot.is_some() {
            return Err(FrameError::BadIndex(f.frame_index));
        }
        *slot = Some(&f.body);
    }

    let mut out = Vec::with_capacity(total_len as usize);
    let mut present = 0usize;
    for chunk in ordered {
        match chunk {
            Some(c) => {
                present += 1;
                out.extend_from_slice(c);
            }
            None => {
                return Err(FrameError::Incomplete {
                    expected: count,
                    got: present,
                });
            }
        }
    }
    if out.len() != total_len as usize {
        return Err(FrameError::InvalidFrame);
    }
    if blake3::hash(&out).as_bytes() != &root {
        return Err(FrameError::DigestMismatch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_cell_split_reorder_and_tamper_detection() {
        let data: Vec<u8> = (0..180_000).map(|i| (i * 31 % 251) as u8).collect();
        let mut frames = split_into_cells(&data).unwrap();
        assert_eq!(frames.len(), 3);
        frames.reverse();
        assert_eq!(reassemble_cells(&frames).unwrap(), data);

        // Tamper one byte -> must fail
        frames[0].body[0] ^= 0xff;
        assert!(reassemble_cells(&frames).is_err());
    }
}
