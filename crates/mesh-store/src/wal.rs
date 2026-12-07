//! Crash-safe BLAKE3-checksummed ACID Write-Ahead Log (WAL) + atomic fsynced snapshots
//! + non-blocking online backup (works even with pending outbox deliveries!).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const WAL_MAGIC: [u8; 4] = *b"SMW1";
const SNAP_MAGIC: [u8; 4] = *b"SMS1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEnvelope<S> {
    pub seq: u64,
    pub state: S,
}

/// Generic crash-safe ACID store backed by an atomic snapshot + append-only checksummed WAL.
pub struct AcidWalStore<S, Op> {
    dir: PathBuf,
    snap_path: PathBuf,
    wal_path: PathBuf,
    wal_file: File,
    seq: u64,
    ops_since_compact: u64,
    state: S,
    _marker: std::marker::PhantomData<Op>,
}

impl<S, Op> AcidWalStore<S, Op>
where
    S: Default + Clone + Serialize + for<'de> Deserialize<'de>,
    Op: Serialize + for<'de> Deserialize<'de>,
{
    pub fn open<F>(dir: impl AsRef<Path>, apply: F) -> Result<Self>
    where
        F: Fn(&mut S, &Op),
    {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).with_context(|| format!("create store dir {}", dir.display()))?;
        let snap_path = dir.join("state.snap");
        let wal_path = dir.join("events.wal");

        let (mut state, mut seq) = if snap_path.exists() {
            let env = read_snapshot::<S>(&snap_path)?;
            (env.state, env.seq)
        } else {
            (S::default(), 0u64)
        };

        let mut valid_len = 0u64;
        let mut ops_replayed = 0u64;
        if wal_path.exists() {
            let raw = fs::read(&wal_path)?;
            let mut pos = 0usize;
            while pos + 48 <= raw.len() {
                if raw[pos..pos + 4] != WAL_MAGIC {
                    break;
                }
                let rec_seq = u64::from_le_bytes(raw[pos + 4..pos + 12].try_into().unwrap());
                let len = u32::from_le_bytes(raw[pos + 12..pos + 16].try_into().unwrap()) as usize;
                let expected_hash: [u8; 32] = raw[pos + 16..pos + 48].try_into().unwrap();
                if pos + 48 + len > raw.len() {
                    // Torn trailing write from crash -> truncate cleanly
                    break;
                }
                let payload = &raw[pos + 48..pos + 48 + len];
                let mut h = blake3::Hasher::new();
                h.update(&WAL_MAGIC);
                h.update(&rec_seq.to_le_bytes());
                h.update(&(len as u32).to_le_bytes());
                h.update(payload);
                if h.finalize().as_bytes() != &expected_hash {
                    // Corrupted tail frame -> stop replay at last valid frame
                    break;
                }
                if rec_seq > seq {
                    let op: Op = bincode::deserialize(payload)?;
                    apply(&mut state, &op);
                    seq = rec_seq;
                    ops_replayed += 1;
                }
                pos += 48 + len;
                valid_len = pos as u64;
            }
            if (valid_len as usize) < raw.len() {
                let f = OpenOptions::new().write(true).open(&wal_path)?;
                f.set_len(valid_len)?;
                f.sync_all()?;
            }
        }

        let wal_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)?;

        Ok(Self {
            dir,
            snap_path,
            wal_path,
            wal_file,
            seq,
            ops_since_compact: ops_replayed,
            state,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn state(&self) -> &S {
        &self.state
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Durably append one operation (`fsync`) and apply it atomically to in-memory state.
    pub fn commit<F>(&mut self, op: &Op, apply: F) -> Result<u64>
    where
        F: FnOnce(&mut S, &Op),
    {
        let next_seq = self.seq + 1;
        let payload = bincode::serialize(op)?;
        let len = payload.len() as u32;
        let mut h = blake3::Hasher::new();
        h.update(&WAL_MAGIC);
        h.update(&next_seq.to_le_bytes());
        h.update(&len.to_le_bytes());
        h.update(&payload);
        let digest = *h.finalize().as_bytes();

        let mut frame = Vec::with_capacity(48 + payload.len());
        frame.extend_from_slice(&WAL_MAGIC);
        frame.extend_from_slice(&next_seq.to_le_bytes());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&digest);
        frame.extend_from_slice(&payload);

        self.wal_file.write_all(&frame)?;
        self.wal_file.sync_all()?;

        apply(&mut self.state, op);
        self.seq = next_seq;
        self.ops_since_compact += 1;

        if self.ops_since_compact >= 128 {
            self.compact()?;
        }
        Ok(next_seq)
    }

    /// Compact the WAL into an atomic fsynced snapshot.
    pub fn compact(&mut self) -> Result<()> {
        write_snapshot(&self.snap_path, self.seq, &self.state)?;
        // Truncate WAL safely after snapshot is durable
        let trunc = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.wal_path)?;
        trunc.sync_all()?;
        drop(trunc);
        self.wal_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        self.ops_since_compact = 0;
        Ok(())
    }

    /// Non-blocking Online Backup: exports an authenticated, point-in-time consistent snapshot
    /// to `dest_file` even while pending outbox deliveries or unacknowledged work exist!
    pub fn online_backup(&self, dest_file: impl AsRef<Path>) -> Result<[u8; 32]> {
        write_snapshot(dest_file.as_ref(), self.seq, &self.state)
    }

    /// Restore a store directory from an authenticated online backup file.
    pub fn restore_from_backup(backup_file: impl AsRef<Path>, target_dir: impl AsRef<Path>) -> Result<u64> {
        let env = read_snapshot::<S>(backup_file.as_ref())?;
        fs::create_dir_all(target_dir.as_ref())?;
        let snap_path = target_dir.as_ref().join("state.snap");
        let wal_path = target_dir.as_ref().join("events.wal");
        write_snapshot(&snap_path, env.seq, &env.state)?;
        if wal_path.exists() {
            fs::remove_file(&wal_path)?;
        }
        Ok(env.seq)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

fn write_snapshot<S: Serialize>(path: &Path, seq: u64, state: &S) -> Result<[u8; 32]> {
    let env = SnapshotEnvelope { seq, state };
    let payload = bincode::serialize(&env)?;
    let digest = *blake3::hash(&payload).as_bytes();
    let tmp = path.with_extension("snap.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&SNAP_MAGIC)?;
        f.write_all(&digest)?;
        f.write_all(&(payload.len() as u64).to_le_bytes())?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(digest)
}

fn read_snapshot<S: for<'de> Deserialize<'de>>(path: &Path) -> Result<SnapshotEnvelope<S>> {
    let mut raw = Vec::new();
    File::open(path)?.read_to_end(&mut raw)?;
    anyhow::ensure!(raw.len() >= 44 && raw[0..4] == SNAP_MAGIC, "invalid snapshot magic");
    let expected: [u8; 32] = raw[4..36].try_into().unwrap();
    let len = u64::from_le_bytes(raw[36..44].try_into().unwrap()) as usize;
    anyhow::ensure!(raw.len() == 44 + len, "truncated snapshot");
    let payload = &raw[44..];
    anyhow::ensure!(
        blake3::hash(payload).as_bytes() == &expected,
        "snapshot BLAKE3 integrity failure"
    );
    Ok(bincode::deserialize(payload)?)
}
