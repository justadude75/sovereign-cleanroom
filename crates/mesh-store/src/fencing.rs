//! Monotonic Freshness Fencing Authority (`B6` rollback & stale-writer protection).
//!
//! Stores a strictly monotone `(generation, max_counter)` anchor OUTSIDE the mutable database
//! directory (representing an external Raft/etcd coordinator or TPM 2.0 NV monotonic counter).
//! - Activating a successor increments `generation`, immediately fencing any already-running
//!   stale writer carrying an older `fencing_token`.
//! - Restoring a coherent old DB snapshot fails closed when its state lags the external anchor.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FencingError {
    #[error("stale writer fenced: presented generation {presented} < active generation {active}")]
    StaleWriter { presented: u64, active: u64 },
    #[error("rollback detected: state counter {state_counter} < monotonic anchor {anchor_counter}")]
    RollbackDetected {
        state_counter: u32,
        anchor_counter: u32,
    },
    #[error("counter conflict: counter {counter} already reserved for different batch digest")]
    CounterConflict { counter: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnchorRecord {
    pub active_generation: u64,
    pub highest_counter: u32,
    pub last_reserved_digest: Option<[u8; 32]>,
}

/// External monotonic fencing anchor (file-backed in single-host/container mode;
/// drop-in replaceable with TPM 2.0 NV counter or Raft/etcd lease backend).
pub struct MonotonicAnchor {
    path: PathBuf,
}

impl MonotonicAnchor {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            let init = AnchorRecord {
                active_generation: 1,
                highest_counter: 0,
                last_reserved_digest: None,
            };
            write_anchor(&path, &init)?;
        }
        Ok(Self { path })
    }

    pub fn read(&self) -> Result<AnchorRecord> {
        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("read monotonic anchor {}", self.path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Increment active deployment generation (fences all older live writers immediately!).
    pub fn advance_generation(&self) -> Result<u64> {
        let mut rec = self.read()?;
        rec.active_generation += 1;
        write_anchor(&self.path, &rec)?;
        Ok(rec.active_generation)
    }

    /// Verify that a local DB state has not been rolled back relative to the external anchor.
    pub fn verify_not_rolled_back(&self, local_highest_counter: u32) -> Result<()> {
        let rec = self.read()?;
        if local_highest_counter < rec.highest_counter {
            return Err(FencingError::RollbackDetected {
                state_counter: local_highest_counter,
                anchor_counter: rec.highest_counter,
            }
            .into());
        }
        Ok(())
    }

    /// Atomically validate fencing token + reserve `(counter, batch_digest)`.
    /// Exact retry of the same `(counter, batch_digest)` is idempotent; conflict or stale
    /// generation fails closed!
    pub fn reserve_counter(
        &self,
        fencing_token: u64,
        counter: u32,
        batch_digest: [u8; 32],
    ) -> Result<()> {
        let mut rec = self.read()?;
        if fencing_token < rec.active_generation {
            return Err(FencingError::StaleWriter {
                presented: fencing_token,
                active: rec.active_generation,
            }
            .into());
        }
        if counter == rec.highest_counter {
            if rec.last_reserved_digest == Some(batch_digest) {
                return Ok(());
            }
            return Err(FencingError::CounterConflict { counter }.into());
        }
        if counter < rec.highest_counter {
            return Err(FencingError::RollbackDetected {
                state_counter: counter,
                anchor_counter: rec.highest_counter,
            }
            .into());
        }
        rec.highest_counter = counter;
        rec.last_reserved_digest = Some(batch_digest);
        write_anchor(&self.path, &rec)?;
        Ok(())
    }

    /// Enforce active generation fence on gateway commit / recipient effect writes.
    pub fn check_fence(&self, fencing_token: u64) -> Result<()> {
        let rec = self.read()?;
        if fencing_token < rec.active_generation {
            return Err(FencingError::StaleWriter {
                presented: fencing_token,
                active: rec.active_generation,
            }
            .into());
        }
        Ok(())
    }

    /// Strictly monotonic catch-up sync for self-healing quorum anchor replicas (NEVER rolls back!).
    pub fn sync_high_water(&self, incoming: &AnchorRecord) -> Result<AnchorRecord> {
        let mut rec = self.read()?;
        let mut changed = false;
        if incoming.active_generation > rec.active_generation {
            rec.active_generation = incoming.active_generation;
            changed = true;
        }
        if incoming.highest_counter > rec.highest_counter {
            rec.highest_counter = incoming.highest_counter;
            rec.last_reserved_digest = incoming.last_reserved_digest;
            changed = true;
        }
        if changed {
            write_anchor(&self.path, &rec)?;
        }
        Ok(rec)
    }
}

fn write_anchor(path: &Path, rec: &AnchorRecord) -> Result<()> {
    let json = serde_json::to_vec_pretty(rec)?;
    let tmp = path.with_extension("anchor.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
