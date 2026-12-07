//! Durable transactional state machines for Source, Gateway (Transactional Outbox),
//! and Recipient (Idempotent Effect + Running Homomorphic BFV Accumulator).

use crate::fencing::MonotonicAnchor;
use crate::wal::AcidWalStore;
use anyhow::Result;
use mesh_proto::{CohortBatch, CommitReceipt, PendingReceipt, SettlementAck};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

// ---------------------------------------------------------------------------
// 1. Source Store (Pre-Proof Durable Admission + Non-Wedging Failure Closure)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SourceStage {
    Admitted,
    ProofIntent,
    RemoteCommitted,
    Acknowledged,
    FailedClosed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceOpRecord {
    pub counter: u32,
    pub request_id: [u8; 32],
    pub batch_digest: [u8; 32],
    pub stage: SourceStage,
    pub private_attempts: u32,
    pub intended_offer_ms: u64,
    pub admitted_ms: u64,
    pub deadline_ms: u64,
    pub pending_receipt: PendingReceipt,
    pub commit_receipt: Option<CommitReceipt>,
    pub settlement_ack: Option<SettlementAck>,
    pub batch: CohortBatch,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceState {
    pub highest_counter: u32,
    pub ops: BTreeMap<u32, SourceOpRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SourceEvent {
    Admit(SourceOpRecord),
    MarkProofIntent { counter: u32 },
    MarkRemoteCommitted { counter: u32, receipt: CommitReceipt },
    MarkAcknowledged { counter: u32, ack: SettlementAck },
    MarkFailedClosed { counter: u32, reason: String },
}

pub fn apply_source_event(state: &mut SourceState, ev: &SourceEvent) {
    match ev {
        SourceEvent::Admit(rec) => {
            if rec.counter > state.highest_counter {
                state.highest_counter = rec.counter;
            }
            state.ops.insert(rec.counter, rec.clone());
        }
        SourceEvent::MarkProofIntent { counter } => {
            if let Some(r) = state.ops.get_mut(counter) {
                r.stage = SourceStage::ProofIntent;
                r.private_attempts += 1;
            }
        }
        SourceEvent::MarkRemoteCommitted { counter, receipt } => {
            if let Some(r) = state.ops.get_mut(counter) {
                r.stage = SourceStage::RemoteCommitted;
                r.commit_receipt = Some(receipt.clone());
            }
        }
        SourceEvent::MarkAcknowledged { counter, ack } => {
            if let Some(r) = state.ops.get_mut(counter) {
                r.stage = SourceStage::Acknowledged;
                r.settlement_ack = Some(ack.clone());
            }
        }
        SourceEvent::MarkFailedClosed { counter, reason } => {
            if let Some(r) = state.ops.get_mut(counter) {
                r.stage = SourceStage::FailedClosed {
                    reason: reason.clone(),
                };
            }
        }
    }
}

pub struct SourceStore {
    wal: AcidWalStore<SourceState, SourceEvent>,
}

impl SourceStore {
    pub fn open(dir: impl AsRef<Path>, anchor: &MonotonicAnchor) -> Result<Self> {
        Self::open_with_verifier(dir, |highest| anchor.verify_not_rolled_back(highest))
    }

    pub fn open_with_verifier<F>(dir: impl AsRef<Path>, verify_fresh: F) -> Result<Self>
    where
        F: FnOnce(u32) -> Result<()>,
    {
        let wal = AcidWalStore::open(dir, apply_source_event)?;
        verify_fresh(wal.state().highest_counter)?;
        Ok(Self { wal })
    }

    pub fn state(&self) -> &SourceState {
        self.wal.state()
    }

    /// Durable pre-proof raw admission (`B2`): immediately persists raw batch + signed PENDING
    /// BEFORE proving starts. Allows new cohorts while earlier cohorts are `RemoteCommitted`
    /// (offline recipient does NOT block source progress — closes `F2`!).
    pub fn admit_raw(
        &mut self,
        anchor: &MonotonicAnchor,
        fencing_token: u64,
        batch: CohortBatch,
        pending_receipt: PendingReceipt,
    ) -> Result<PendingReceipt> {
        self.admit_raw_with_fence(batch, pending_receipt, |counter, digest| {
            anchor.reserve_counter(fencing_token, counter, digest)
        })
    }

    pub fn admit_raw_with_fence<F>(
        &mut self,
        batch: CohortBatch,
        pending_receipt: PendingReceipt,
        reserve_fn: F,
    ) -> Result<PendingReceipt>
    where
        F: FnOnce(u32, [u8; 32]) -> Result<()>,
    {
        let batch_digest = batch.batch_digest();
        reserve_fn(batch.counter, batch_digest)?;

        if let Some(existing) = self.wal.state().ops.get(&batch.counter) {
            anyhow::ensure!(
                existing.batch_digest == batch_digest,
                "counter {} conflict with different batch digest",
                batch.counter
            );
            return Ok(existing.pending_receipt.clone());
        }

        // Only block if an earlier counter is STILL locally unproved (`Admitted` or `ProofIntent`);
        // `RemoteCommitted`, `Acknowledged`, and `FailedClosed` do NOT block new admissions!
        for (&c, op) in &self.wal.state().ops {
            if c < batch.counter
                && matches!(op.stage, SourceStage::Admitted | SourceStage::ProofIntent)
            {
                anyhow::bail!(
                    "earlier counter {c} still in local stage {:?}; reconcile before admitting {}",
                    op.stage,
                    batch.counter
                );
            }
        }

        let rec = SourceOpRecord {
            counter: batch.counter,
            request_id: batch.request_id(),
            batch_digest,
            stage: SourceStage::Admitted,
            private_attempts: 0,
            intended_offer_ms: batch.intended_offer_ms,
            admitted_ms: batch.admitted_ms,
            deadline_ms: batch.deadline_ms,
            pending_receipt: pending_receipt.clone(),
            commit_receipt: None,
            settlement_ack: None,
            batch,
        };
        self.wal.commit(&SourceEvent::Admit(rec), apply_source_event)?;
        Ok(pending_receipt)
    }

    /// Record exactly ONE private proof intent before proving (never auto-reproves!).
    pub fn begin_proof_intent(&mut self, counter: u32) -> Result<()> {
        let op = self
            .wal
            .state()
            .ops
            .get(&counter)
            .ok_or_else(|| anyhow::anyhow!("unknown counter {counter}"))?;
        anyhow::ensure!(
            op.stage == SourceStage::Admitted && op.private_attempts == 0,
            "refusing duplicate/unsafe private proof attempt for counter {counter} (stage={:?}, attempts={})",
            op.stage,
            op.private_attempts
        );
        self.wal
            .commit(&SourceEvent::MarkProofIntent { counter }, apply_source_event)?;
        Ok(())
    }

    pub fn mark_remote_committed(&mut self, counter: u32, receipt: CommitReceipt) -> Result<()> {
        self.wal.commit(
            &SourceEvent::MarkRemoteCommitted { counter, receipt },
            apply_source_event,
        )?;
        Ok(())
    }

    pub fn mark_acknowledged(&mut self, counter: u32, ack: SettlementAck) -> Result<()> {
        self.wal.commit(
            &SourceEvent::MarkAcknowledged { counter, ack },
            apply_source_event,
        )?;
        Ok(())
    }

    /// Explicitly retire a positively cleaned failed/expired attempt without reproofing
    /// so subsequent counters can progress safely!
    pub fn close_failed_attempt(&mut self, counter: u32, reason: String) -> Result<()> {
        let op = self
            .wal
            .state()
            .ops
            .get(&counter)
            .ok_or_else(|| anyhow::anyhow!("unknown counter {counter}"))?;
        anyhow::ensure!(
            matches!(op.stage, SourceStage::Admitted | SourceStage::ProofIntent),
            "cannot fail-close already committed/settled counter {counter}"
        );
        self.wal.commit(
            &SourceEvent::MarkFailedClosed { counter, reason },
            apply_source_event,
        )?;
        Ok(())
    }

    /// Crash-recovery & watchdog helper: fail-close any `ProofIntent` (interrupted mid-proof)
    /// or expired `Admitted` attempt whose deadline passed so the stream never wedges.
    pub fn reconcile_stale_attempts(&mut self, now_ms: u64, fail_in_flight_on_boot: bool) -> Result<Vec<u32>> {
        let mut to_close = Vec::new();
        for (&counter, op) in &self.wal.state().ops {
            if fail_in_flight_on_boot && op.stage == SourceStage::ProofIntent {
                to_close.push((counter, "INTERRUPTED_PROOF_INTENT_RECOVERY".to_string()));
            } else if matches!(op.stage, SourceStage::Admitted | SourceStage::ProofIntent)
                && now_ms >= op.deadline_ms
            {
                to_close.push((counter, "WATCHDOG_DEADLINE_EXPIRED".to_string()));
            }
        }
        let mut closed = Vec::new();
        for (c, reason) in to_close {
            self.close_failed_attempt(c, reason)?;
            closed.push(c);
        }
        Ok(closed)
    }

    pub fn restore_from_backup(backup_file: impl AsRef<Path>, target_dir: impl AsRef<Path>) -> Result<u64> {
        AcidWalStore::<SourceState, SourceEvent>::restore_from_backup(backup_file, target_dir)
    }

    pub fn online_backup(&self, dest: impl AsRef<Path>) -> Result<[u8; 32]> {
        self.wal.online_backup(dest)
    }
}

// ---------------------------------------------------------------------------
// 2. Gateway Store (Atomic Commit + Transactional Outbox)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OutboxStatus {
    Pending,
    Delivered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayCommitRecord {
    pub request_id: [u8; 32],
    pub package_digest: [u8; 32],
    pub fhe_key_id: [u8; 32],
    pub counter: u32,
    pub receipt: CommitReceipt,
    pub outbox_status: OutboxStatus,
    pub delivery_attempts: u32,
    pub settlement_ack: Option<SettlementAck>,
    /// Serialized `Ciphertext` + public metadata stored for async outbox delivery
    pub ciphertext_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayState {
    pub commits: BTreeMap<[u8; 32], GatewayCommitRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GatewayEvent {
    CommitAndEnqueue(GatewayCommitRecord),
    MarkDelivered {
        request_id: [u8; 32],
        ack: SettlementAck,
    },
    RecordDeliveryAttempt {
        request_id: [u8; 32],
    },
}

pub fn apply_gateway_event(state: &mut GatewayState, ev: &GatewayEvent) {
    match ev {
        GatewayEvent::CommitAndEnqueue(rec) => {
            state.commits.insert(rec.request_id, rec.clone());
        }
        GatewayEvent::MarkDelivered { request_id, ack } => {
            if let Some(c) = state.commits.get_mut(request_id) {
                c.outbox_status = OutboxStatus::Delivered;
                c.settlement_ack = Some(ack.clone());
            }
        }
        GatewayEvent::RecordDeliveryAttempt { request_id } => {
            if let Some(c) = state.commits.get_mut(request_id) {
                c.delivery_attempts += 1;
            }
        }
    }
}

pub struct GatewayStore {
    wal: AcidWalStore<GatewayState, GatewayEvent>,
}

impl GatewayStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            wal: AcidWalStore::open(dir, apply_gateway_event)?,
        })
    }

    pub fn state(&self) -> &GatewayState {
        self.wal.state()
    }

    /// Atomically commit verified result AND insert pending outbox record in ONE WAL frame.
    /// Enforces fencing token and strict idempotency on duplicate `request_id`.
    pub fn commit_and_enqueue(
        &mut self,
        anchor: &MonotonicAnchor,
        fencing_token: u64,
        rec: GatewayCommitRecord,
    ) -> Result<CommitReceipt> {
        self.commit_and_enqueue_with_fence(rec, || anchor.check_fence(fencing_token))
    }

    pub fn commit_and_enqueue_with_fence<F>(
        &mut self,
        rec: GatewayCommitRecord,
        check_fence_fn: F,
    ) -> Result<CommitReceipt>
    where
        F: FnOnce() -> Result<()>,
    {
        check_fence_fn()?;
        if let Some(existing) = self.wal.state().commits.get(&rec.request_id) {
            anyhow::ensure!(
                existing.package_digest == rec.package_digest,
                "conflicting package digest for existing request_id"
            );
            return Ok(existing.receipt.clone());
        }
        let receipt = rec.receipt.clone();
        self.wal
            .commit(&GatewayEvent::CommitAndEnqueue(rec), apply_gateway_event)?;
        Ok(receipt)
    }

    pub fn pending_outbox(&self) -> Vec<GatewayCommitRecord> {
        let mut out: Vec<GatewayCommitRecord> = self
            .wal
            .state()
            .commits
            .values()
            .filter(|c| c.outbox_status == OutboxStatus::Pending)
            .cloned()
            .collect();
        out.sort_by_key(|c| (c.counter, c.receipt.committed_ms, c.request_id));
        out
    }

    pub fn mark_delivered(&mut self, request_id: [u8; 32], ack: SettlementAck) -> Result<()> {
        self.wal.commit(
            &GatewayEvent::MarkDelivered { request_id, ack },
            apply_gateway_event,
        )?;
        Ok(())
    }

    pub fn record_attempt(&mut self, request_id: [u8; 32]) -> Result<()> {
        self.wal.commit(
            &GatewayEvent::RecordDeliveryAttempt { request_id },
            apply_gateway_event,
        )?;
        Ok(())
    }

    /// Non-blocking online backup even when pending outbox entries exist (closes `F3`!).
    pub fn online_backup(&self, dest: impl AsRef<Path>) -> Result<[u8; 32]> {
        self.wal.online_backup(dest)
    }

    pub fn restore_from_backup(backup_file: impl AsRef<Path>, target_dir: impl AsRef<Path>) -> Result<u64> {
        AcidWalStore::<GatewayState, GatewayEvent>::restore_from_backup(backup_file, target_dir)
    }
}

// ---------------------------------------------------------------------------
// 3. Recipient Store (Idempotent Effect + Grant Dedup + Cumulative BFV State)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientEffectRecord {
    pub request_id: [u8; 32],
    pub package_digest: [u8; 32],
    pub fhe_key_id: [u8; 32],
    pub decrypted_sum: u64,
    pub ack: SettlementAck,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecipientState {
    pub effects: BTreeMap<[u8; 32], RecipientEffectRecord>,
    pub cumulative_sum: u64,
    pub grant_consumptions: u64,
    pub pasta_settlements: u64,
    pub pasta_cumulative_sum: u64,
    /// Per-FHE-key running homomorphically summed BFV ciphertext bytes (real FHE analytics!)
    pub homomorphic_accumulators: BTreeMap<[u8; 32], Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecipientEvent {
    ApplyEffect {
        record: RecipientEffectRecord,
        updated_accumulator: Vec<u8>,
    },
    ApplyPastaEffect {
        request_id: [u8; 32],
        cohort_sum: u64,
    },
}

pub fn apply_recipient_event(state: &mut RecipientState, ev: &RecipientEvent) {
    match ev {
        RecipientEvent::ApplyEffect {
            record,
            updated_accumulator,
        } => {
            if !state.effects.contains_key(&record.request_id) {
                state.cumulative_sum += record.decrypted_sum;
                state.grant_consumptions += 1;
                state
                    .homomorphic_accumulators
                    .insert(record.fhe_key_id, updated_accumulator.clone());
                state.effects.insert(record.request_id, record.clone());
            }
        }
        RecipientEvent::ApplyPastaEffect {
            request_id: _,
            cohort_sum,
        } => {
            state.pasta_settlements += 1;
            state.pasta_cumulative_sum += *cohort_sum;
        }
    }
}

pub struct RecipientStore {
    wal: AcidWalStore<RecipientState, RecipientEvent>,
}

impl RecipientStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            wal: AcidWalStore::open(dir, apply_recipient_event)?,
        })
    }

    pub fn state(&self) -> &RecipientState {
        self.wal.state()
    }

    /// Exactly-once idempotent effect application: retries return the byte-identical
    /// original `SettlementAck` with ZERO duplicate effect or grant consumption!
    pub fn apply_effect(
        &mut self,
        record: RecipientEffectRecord,
        updated_accumulator: Vec<u8>,
    ) -> Result<SettlementAck> {
        if let Some(existing) = self.wal.state().effects.get(&record.request_id) {
            anyhow::ensure!(
                existing.package_digest == record.package_digest,
                "conflicting package digest for already settled request_id"
            );
            return Ok(existing.ack.clone());
        }
        let ack = record.ack.clone();
        self.wal.commit(
            &RecipientEvent::ApplyEffect {
                record,
                updated_accumulator,
            },
            apply_recipient_event,
        )?;
        Ok(ack)
    }

    pub fn apply_pasta_effect(&mut self, request_id: [u8; 32], cohort_sum: u64) -> Result<u64> {
        self.wal.commit(
            &RecipientEvent::ApplyPastaEffect {
                request_id,
                cohort_sum,
            },
            apply_recipient_event,
        )?;
        Ok(self.wal.state().pasta_cumulative_sum)
    }

    pub fn online_backup(&self, dest: impl AsRef<Path>) -> Result<[u8; 32]> {
        self.wal.online_backup(dest)
    }

    pub fn restore_from_backup(backup_file: impl AsRef<Path>, target_dir: impl AsRef<Path>) -> Result<u64> {
        AcidWalStore::<RecipientState, RecipientEvent>::restore_from_backup(backup_file, target_dir)
    }
}
