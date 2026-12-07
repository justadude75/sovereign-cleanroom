pub mod fencing;
pub mod state;
pub mod wal;

pub use fencing::*;
pub use state::*;
pub use wal::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn wal_crash_truncation_online_backup_and_fencing_rollback() {
        let base = std::env::temp_dir().join(format!(
            "smesh_store_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. WAL durability + torn-tail crash recovery + online backup/restore
        let wal_dir = base.join("wal");
        {
            let mut store = AcidWalStore::<Vec<u64>, u64>::open(&wal_dir, |s, ev| s.push(*ev))
                .unwrap();
            store.commit(&10, |s, ev| s.push(*ev)).unwrap();
            store.commit(&20, |s, ev| s.push(*ev)).unwrap();
            store.online_backup(base.join("bkp.snap")).unwrap();
            store.commit(&30, |s, ev| s.push(*ev)).unwrap();
        }
        // Simulate power-loss torn tail bytes appended to active WAL
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(wal_dir.join("events.wal"))
            .unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let recovered =
            AcidWalStore::<Vec<u64>, u64>::open(&wal_dir, |s, ev| s.push(*ev)).unwrap();
        assert_eq!(recovered.state(), &vec![10, 20, 30]);

        // Restore online backup taken before commit 30
        let restored_dir = base.join("restored");
        AcidWalStore::<Vec<u64>, u64>::restore_from_backup(base.join("bkp.snap"), &restored_dir)
            .unwrap();
        let restored =
            AcidWalStore::<Vec<u64>, u64>::open(&restored_dir, |s, ev| s.push(*ev)).unwrap();
        assert_eq!(restored.state(), &vec![10, 20]);

        // 2. Monotonic fencing + coherent-DB rollback refusal + counter conflict refusal
        let anchor = MonotonicAnchor::open(base.join("anchor.json")).unwrap();
        let tok1 = anchor.read().unwrap().active_generation;
        anchor.reserve_counter(tok1, 5, [1u8; 32]).unwrap();
        // Idempotent exact retry passes; conflicting digest at same counter fails closed
        anchor.reserve_counter(tok1, 5, [1u8; 32]).unwrap();
        assert!(anchor.reserve_counter(tok1, 5, [2u8; 32]).is_err());
        assert!(anchor.verify_not_rolled_back(5).is_ok());
        assert!(
            anchor.verify_not_rolled_back(4).is_err(),
            "stale rolled-back DB counter must be refused"
        );
        let tok2 = anchor.advance_generation().unwrap();
        assert!(tok2 > tok1);
        assert!(
            anchor.check_fence(tok1).is_err(),
            "stale writer fencing token must be refused"
        );
        assert!(anchor.check_fence(tok2).is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }
}
