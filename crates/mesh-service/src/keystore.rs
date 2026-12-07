//! Persistent Authenticated Keystore with Windows DPAPI Sealing & Strict Least-Privilege Separation.
//!
//! Master KEK resolution order:
//! 1. `SMESH_MASTER_KEY_HEX` environment variable (64 hex chars = 256-bit Cloud KMS / Vault / HSM KEK)
//! 2. On Windows: OS-native DPAPI-encrypted `<dir>/secrets/.master.dpapi` (`CryptProtectData`, ZERO plaintext key on disk!)
//! 3. On non-Windows without env KEK: `<dir>/secrets/.master.key`
//!
//! Role-scoped sealed bundles (`NIST SP 800-232 Ascon-AEAD128`):
//! - `public/bundle.bin`            : Org CA cert, SourceRoster, dynamic DeviceRegistry, active/retired
//!                                    BFV public keys, Track 2 PASTA-3 public/Galois keys + cyclic-packed
//!                                    encrypted sensor key slots, hybrid-signed `ReleaseManifest`.
//! - `secrets/ca.sealed`            : Org CA signing key + ReleaseManifest authority key.
//! - `secrets/source.sealed`        : Source signing key + enrolled Ascon & PASTA-3 edge device secrets.
//! - `secrets/gateway.sealed`       : Gateway receipt signing key + PASTA-3 MAC auth keys ONLY
//!                                    (ZERO sensor encryption keys & ZERO FHE secret keys!).
//! - `secrets/recipient.sealed`     : Recipient signing key ONLY when distributed custodians are active!
//!                                    (ZERO FHE secret keys or shares on Recipient!).
//! - `secrets/custodian-{1..N}.sealed`: Independent per-custodian Shamir `t`-of-`N` shares for BOTH
//!                                    Track 1 BFV AND Track 2 PASTA-3 + custodian hybrid signing key!

use crate::config::MeshConfig;
use crate::pki::{OrgCa, OrgCaBundle};
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use mesh_fhe::{
    PASTA_BRANCH, PastaBfvCiphertext, PastaBfvContext, PastaPublicKey, PastaThresholdKeyShare,
    PublicKey, ThresholdKeyShare, dkg_combine_public_key, dkg_finalize_party, dkg_round1,
};
use mesh_proto::{
    COHORT_SIZE, DeviceStatus, EnrolledSourceSecret, ReleaseManifest, SourceRoster,
    ascon_aead128_decrypt, ascon_aead128_encrypt, now_unix_ms,
};
use mesh_zk::compute_custodian_share_commitment;
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

const SEALED_MAGIC: [u8; 4] = *b"SMK2";

#[derive(Serialize, Deserialize)]
struct SealedBlob {
    magic: [u8; 4],
    domain: String,
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Pluggable Enterprise KMS / HSM / Windows DPAPI Master KEK Resolution
// ---------------------------------------------------------------------------

/// Resolve 256-bit master KEK via pluggable KMS/HSM provider (`kms.rs`).
pub fn load_or_create_master_key(dir: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
    crate::kms::load_or_create_master_key(dir, create_if_missing)
}

fn derive_subkey(master: &[u8; 32], domain: &str) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(master);
    h.update(b"SMESH-KEYSTORE-SUBKEY-V2\0");
    h.update(domain.as_bytes());
    h.finalize().as_bytes()[0..16].try_into().unwrap()
}

pub fn seal_to_file<T: Serialize>(
    master: &[u8; 32],
    domain: &str,
    path: &Path,
    value: &T,
) -> Result<()> {
    let pt = bincode::serialize(value)?;
    let key = derive_subkey(master, domain);
    let mut nonce = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce);
    let ad = format!("SMESH-KEYSTORE-V2:{domain}");
    let (ciphertext, tag) = ascon_aead128_encrypt(&key, &nonce, ad.as_bytes(), &pt);
    let blob = SealedBlob {
        magic: SEALED_MAGIC,
        domain: domain.to_string(),
        nonce,
        ciphertext,
        tag,
    };
    atomic_write(path, &bincode::serialize(&blob)?)?;
    Ok(())
}

pub fn unseal_from_file<T: for<'de> Deserialize<'de>>(
    master: &[u8; 32],
    expected_domain: &str,
    path: &Path,
) -> Result<T> {
    let raw = fs::read(path).with_context(|| format!("read sealed file {}", path.display()))?;
    let blob: SealedBlob = bincode::deserialize(&raw)?;
    anyhow::ensure!(blob.magic == SEALED_MAGIC, "invalid sealed keystore magic");
    anyhow::ensure!(
        blob.domain == expected_domain,
        "keystore domain mismatch: expected {expected_domain}, got {}",
        blob.domain
    );
    let key = derive_subkey(master, expected_domain);
    let ad = format!("SMESH-KEYSTORE-V2:{expected_domain}");
    let pt = ascon_aead128_decrypt(&key, &blob.nonce, ad.as_bytes(), &blob.ciphertext, &blob.tag)
        .ok_or_else(|| {
            anyhow::anyhow!("keystore AEAD authentication failed for {}", path.display())
        })?;
    Ok(bincode::deserialize(&pt)?)
}

// ---------------------------------------------------------------------------
// Public & Role-Scoped Keystore Schemas
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
pub struct PublicFheKeyring {
    pub active_key_id: [u8; 32],
    pub keys: BTreeMap<[u8; 32], PublicKey>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PastaPublicEnrollment {
    pub pk: PastaPublicKey,
    /// Cyclic-slot-packed encrypted sensor keys (`enc_key_l[0..16]`, `enc_key_r[0..16]`).
    pub enc_key_l: Vec<PastaBfvCiphertext>,
    pub enc_key_r: Vec<PastaBfvCiphertext>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PublicBundle {
    pub ca_cert_der: Vec<u8>,
    pub roster: SourceRoster,
    /// Dynamic enrollment/revocation registry keyed by `source_id`.
    pub device_registry: BTreeMap<u32, DeviceStatus>,
    pub fhe_keyring: PublicFheKeyring,
    pub pasta_public: PastaPublicEnrollment,
    pub custodian_vks: BTreeMap<u32, [u8; 32]>,
    /// Pinned 256-bit NTT Poseidon2-8 share commitments `(fhe_key_id, party_id) -> commit`
    /// for 128-bit PQ verifiable partial-decryption STARKs (catches Byzantine custodians 100%!).
    pub custodian_share_commits: BTreeMap<([u8; 32], u32), [u64; 4]>,
    pub manifest: ReleaseManifest,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CaSecrets {
    pub org_ca: OrgCaBundle,
    pub authority_sk_seed: [u8; 32],
    pub next_cert_serial: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SourceSecrets {
    pub source_sk_seed: [u8; 32],
    pub enrolled_sources: Vec<EnrolledSourceSecret>,
    pub pasta_keys_l: Vec<[u64; PASTA_BRANCH]>,
    pub pasta_keys_r: Vec<[u64; PASTA_BRANCH]>,
    pub pasta_auth_keys: Vec<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GatewaySecrets {
    pub gateway_sk_seed: [u8; 32],
    /// MAC auth keys to verify external Track 2 `PastaEdgePacket` authenticity (ZERO PASTA encryption keys!).
    pub pasta_auth_keys: Vec<[u8; 32]>,
}

/// Recipient holds ZERO FHE secret keys or shares — only its signing key!
/// All decryption happens via distributed `t`-of-`N` custodian partial decryptions over hybrid PQ mTLS.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecipientSecrets {
    pub recipient_sk_seed: [u8; 32],
}

/// Independent Custodian role secrets: holds ONLY this single party's Shamir share (`party_id in 1..=N`).
#[derive(Clone, Serialize, Deserialize)]
pub struct CustodianSecrets {
    pub party_id: u32,
    pub custodian_sk_seed: [u8; 32],
    pub track1_shares: BTreeMap<[u8; 32], ThresholdKeyShare>,
    pub track2_shares: BTreeMap<[u8; 32], PastaThresholdKeyShare>,
}

pub fn init_deployment_keystore(dir: &Path, cfg: &MeshConfig) -> Result<PublicBundle> {
    fs::create_dir_all(dir.join("public"))?;
    fs::create_dir_all(dir.join("secrets"))?;
    let master = load_or_create_master_key(dir, true)?;

    let mut rng = rand::rng();
    let mut enrolled_sources = Vec::with_capacity(COHORT_SIZE);
    let mut pub_sources = Vec::with_capacity(COHORT_SIZE);
    let mut device_registry = BTreeMap::new();
    for s in 0..COHORT_SIZE {
        let mut aead_key = [0u8; 16];
        let mut signing_seed = [0u8; 32];
        rng.fill_bytes(&mut aead_key);
        rng.fill_bytes(&mut signing_seed);
        let sec = EnrolledSourceSecret {
            source_id: s as u32,
            aead_key,
            signing_seed,
        };
        pub_sources.push(sec.public_record(cfg.epoch, cfg.deployment_tag));
        device_registry.insert(s as u32, DeviceStatus::Active);
        enrolled_sources.push(sec);
    }
    let roster = SourceRoster {
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        sources: pub_sources,
    };

    let rand_seed = || {
        let mut s = [0u8; 32];
        rand::rng().fill_bytes(&mut s);
        s
    };
    let authority_sk_seed = rand_seed();
    let source_sk_seed = rand_seed();
    let gateway_sk_seed = rand_seed();
    let recipient_sk_seed = rand_seed();

    let org_ca = OrgCa::generate("Sovereign-Mesh-Org-CA");

    // 1. Track 1 BFV joint key via DEALERLESS Threshold RLWE DKG (ZERO full secret key ever created!)
    let mut dkg_session = [0u8; 32];
    rng.fill_bytes(&mut dkg_session);
    let r1_outs: Vec<_> = (1..=cfg.threshold_n)
        .map(|p| dkg_round1(dkg_session, p as u32, cfg.threshold_t, cfg.threshold_n, &mut rng))
        .collect();
    let pub_shares: Vec<_> = r1_outs.iter().map(|o| o.public_share.clone()).collect();
    let joint_pk = dkg_combine_public_key(dkg_session, &pub_shares)?;
    let t1_shares: Vec<ThresholdKeyShare> = (1..=cfg.threshold_n)
        .map(|p| {
            let inbox: Vec<_> = r1_outs
                .iter()
                .map(|o| o.sub_shares[p - 1].clone())
                .collect();
            dkg_finalize_party(p as u32, &joint_pk, &inbox)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut fhe_pks = BTreeMap::new();
    fhe_pks.insert(joint_pk.key_id, joint_pk.clone());
    let fhe_keyring = PublicFheKeyring {
        active_key_id: joint_pk.key_id,
        keys: fhe_pks,
    };
    let mut custodian_share_commits = BTreeMap::new();
    for sh in &t1_shares {
        custodian_share_commits.insert(
            (joint_pk.key_id, sh.party_id),
            compute_custodian_share_commitment(sh),
        );
    }

    // 2. Track 2 Full 4-round PASTA-3 + Galois rotation keys -> split SK into Shamir t-of-N custodian shares!
    let pasta_ctx = PastaBfvContext::new();
    let (pasta_pk, pasta_sk) = pasta_ctx.keygen(&mut rng);
    let t2_shares =
        pasta_ctx.split_secret_key_shamir(&pasta_sk, cfg.threshold_t, cfg.threshold_n, &mut rng);

    let mut pasta_keys_l = vec![[0u64; PASTA_BRANCH]; COHORT_SIZE];
    let mut pasta_keys_r = vec![[0u64; PASTA_BRANCH]; COHORT_SIZE];
    let mut pasta_auth_keys = vec![[0u8; 32]; COHORT_SIZE];
    for s in 0..COHORT_SIZE {
        rng.fill_bytes(&mut pasta_auth_keys[s]);
        for b in 0..PASTA_BRANCH {
            pasta_keys_l[s][b] = rng.random_range(0..mesh_fhe::PASTA_T);
            pasta_keys_r[s][b] = rng.random_range(0..mesh_fhe::PASTA_T);
        }
    }
    // Pack transposed PASTA keys in canonical cyclic Galois slot order!
    let enc_key_l: Vec<PastaBfvCiphertext> = (0..PASTA_BRANCH)
        .map(|b| {
            let vals: Vec<u64> = (0..COHORT_SIZE).map(|s| pasta_keys_l[s][b]).collect();
            let slots = PastaBfvContext::pack_cyclic_slots(&vals);
            pasta_ctx.encrypt_simd(&pasta_pk, &slots, &mut rng)
        })
        .collect();
    let enc_key_r: Vec<PastaBfvCiphertext> = (0..PASTA_BRANCH)
        .map(|b| {
            let vals: Vec<u64> = (0..COHORT_SIZE).map(|s| pasta_keys_r[s][b]).collect();
            let slots = PastaBfvContext::pack_cyclic_slots(&vals);
            pasta_ctx.encrypt_simd(&pasta_pk, &slots, &mut rng)
        })
        .collect();

    let pasta_public = PastaPublicEnrollment {
        pk: pasta_pk,
        enc_key_l,
        enc_key_r,
    };

    // 3. Persist independent sealed share files for each Custodian (`1..=threshold_n`)
    let mut custodian_vks = BTreeMap::new();
    for idx in 0..cfg.threshold_n {
        let party_id = (idx + 1) as u32;
        let c_seed = rand_seed();
        let c_sk = SigningKey::from_bytes(&c_seed);
        custodian_vks.insert(party_id, c_sk.verifying_key().to_bytes());

        let mut track1_shares = BTreeMap::new();
        track1_shares.insert(joint_pk.key_id, t1_shares[idx].clone());
        let mut track2_shares = BTreeMap::new();
        track2_shares.insert(pasta_public.pk.key_id, t2_shares[idx].clone());

        seal_to_file(
            &master,
            &format!("custodian-{party_id}"),
            &dir.join(format!("secrets/custodian-{party_id}.sealed")),
            &CustodianSecrets {
                party_id,
                custodian_sk_seed: c_seed,
                track1_shares,
                track2_shares,
            },
        )?;
    }

    let now = now_unix_ms();
    let authority_sk = SigningKey::from_bytes(&authority_sk_seed);
    let manifest = ReleaseManifest {
        version: 1,
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        not_before_ms: now.saturating_sub(5_000),
        expires_ms: now + 30 * 86_400_000,
        roster_digest: roster.digest(),
        active_fhe_key_id: fhe_keyring.active_key_id,
        previous_fhe_key_ids: vec![],
        security_profile: format!(
            "HYBRID-PQ128-MLDSA65-MLKEM768-Plonky3-Ascon-GrecoBFV-PASTA3-4R-Galois-Shamir{}of{}",
            cfg.threshold_t, cfg.threshold_n
        ),
        ..Default::default()
    }
    .sign(&authority_sk);
    anyhow::ensure!(manifest.verify(now));

    let pub_bundle = PublicBundle {
        ca_cert_der: org_ca.ca_cert_der.clone(),
        roster,
        device_registry,
        fhe_keyring,
        pasta_public,
        custodian_vks,
        custodian_share_commits,
        manifest,
    };

    save_public_bundle(dir, &pub_bundle)?;
    seal_to_file(
        &master,
        "ca",
        &dir.join("secrets/ca.sealed"),
        &CaSecrets {
            org_ca: org_ca.to_bundle(),
            authority_sk_seed,
            next_cert_serial: 100,
        },
    )?;
    seal_to_file(
        &master,
        "source",
        &dir.join("secrets/source.sealed"),
        &SourceSecrets {
            source_sk_seed,
            enrolled_sources,
            pasta_keys_l,
            pasta_keys_r,
            pasta_auth_keys: pasta_auth_keys.clone(),
        },
    )?;
    seal_to_file(
        &master,
        "gateway",
        &dir.join("secrets/gateway.sealed"),
        &GatewaySecrets {
            gateway_sk_seed,
            pasta_auth_keys,
        },
    )?;
    seal_to_file(
        &master,
        "recipient",
        &dir.join("secrets/recipient.sealed"),
        &RecipientSecrets { recipient_sk_seed },
    )?;

    Ok(pub_bundle)
}

pub fn save_public_bundle(dir: &Path, bundle: &PublicBundle) -> Result<()> {
    atomic_write(&dir.join("public/bundle.bin"), &bincode::serialize(bundle)?)
}

pub fn load_public_bundle(dir: &Path) -> Result<PublicBundle> {
    let raw = fs::read(dir.join("public/bundle.bin"))
        .with_context(|| format!("read public bundle under {}", dir.display()))?;
    let b: PublicBundle = bincode::deserialize(&raw)?;
    anyhow::ensure!(
        b.manifest.verify(now_unix_ms()),
        "ReleaseManifest hybrid Ed25519+ML-DSA-65 signature or validity window check FAILED!"
    );
    Ok(b)
}

pub fn load_ca_secrets(dir: &Path) -> Result<CaSecrets> {
    let master = load_or_create_master_key(dir, false)?;
    unseal_from_file(&master, "ca", &dir.join("secrets/ca.sealed"))
}

pub fn save_ca_secrets(dir: &Path, s: &CaSecrets) -> Result<()> {
    let master = load_or_create_master_key(dir, false)?;
    seal_to_file(&master, "ca", &dir.join("secrets/ca.sealed"), s)
}

pub fn load_source_secrets(dir: &Path) -> Result<SourceSecrets> {
    let master = load_or_create_master_key(dir, false)?;
    unseal_from_file(&master, "source", &dir.join("secrets/source.sealed"))
}

pub fn save_source_secrets(dir: &Path, s: &SourceSecrets) -> Result<()> {
    let master = load_or_create_master_key(dir, false)?;
    seal_to_file(&master, "source", &dir.join("secrets/source.sealed"), s)
}

pub fn load_gateway_secrets(dir: &Path) -> Result<GatewaySecrets> {
    let master = load_or_create_master_key(dir, false)?;
    unseal_from_file(&master, "gateway", &dir.join("secrets/gateway.sealed"))
}

pub fn load_recipient_secrets(dir: &Path) -> Result<RecipientSecrets> {
    let master = load_or_create_master_key(dir, false)?;
    unseal_from_file(&master, "recipient", &dir.join("secrets/recipient.sealed"))
}

pub fn load_custodian_secrets(dir: &Path, party_id: u32) -> Result<CustodianSecrets> {
    let master = load_or_create_master_key(dir, false)?;
    unseal_from_file(
        &master,
        &format!("custodian-{party_id}"),
        &dir.join(format!("secrets/custodian-{party_id}.sealed")),
    )
}

pub fn save_custodian_secrets(dir: &Path, s: &CustodianSecrets) -> Result<()> {
    let master = load_or_create_master_key(dir, false)?;
    seal_to_file(
        &master,
        &format!("custodian-{}", s.party_id),
        &dir.join(format!("secrets/custodian-{}.sealed", s.party_id)),
        s,
    )
}

/// Persist a newly rotated dealerless DKG joint `PublicKey` + all custodian share commitments
/// into `public/bundle.bin` and re-sign the hybrid Ed25519 + ML-DSA-65 `ReleaseManifest`.
pub fn publish_dkg_key_on_disk(
    dir: &Path,
    cfg: &MeshConfig,
    new_pk: PublicKey,
    new_commits: BTreeMap<u32, [u64; 4]>,
) -> Result<ReleaseManifest> {
    let mut pub_bundle = load_public_bundle(dir)?;
    let ca_sec = load_ca_secrets(dir)?;
    let prev_active = pub_bundle.fhe_keyring.active_key_id;

    pub_bundle
        .fhe_keyring
        .keys
        .insert(new_pk.key_id, new_pk.clone());
    pub_bundle.fhe_keyring.active_key_id = new_pk.key_id;
    for (pid, commit) in new_commits {
        pub_bundle
            .custodian_share_commits
            .insert((new_pk.key_id, pid), commit);
    }

    let mut prev_list = pub_bundle.manifest.previous_fhe_key_ids.clone();
    if !prev_list.contains(&prev_active) {
        prev_list.push(prev_active);
    }
    let now = now_unix_ms();
    let authority_sk = SigningKey::from_bytes(&ca_sec.authority_sk_seed);
    let new_manifest = ReleaseManifest {
        version: pub_bundle.manifest.version + 1,
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        not_before_ms: now.saturating_sub(5_000),
        expires_ms: now + 30 * 86_400_000,
        roster_digest: pub_bundle.roster.digest(),
        active_fhe_key_id: new_pk.key_id,
        previous_fhe_key_ids: prev_list,
        security_profile: pub_bundle.manifest.security_profile.clone(),
        ..Default::default()
    }
    .sign(&authority_sk);
    anyhow::ensure!(new_manifest.verify(now));
    pub_bundle.manifest = new_manifest.clone();
    save_public_bundle(dir, &pub_bundle)?;
    Ok(new_manifest)
}

/// Zero-setup FHE key rotation (local dealerless DKG fallback when rotating offline).
pub fn rotate_fhe_key_on_disk(
    dir: &Path,
    cfg: &MeshConfig,
) -> Result<(PublicKey, ReleaseManifest)> {
    let mut rng = rand::rng();
    let mut session = [0u8; 32];
    rng.fill_bytes(&mut session);
    let r1_outs: Vec<_> = (1..=cfg.threshold_n)
        .map(|p| dkg_round1(session, p as u32, cfg.threshold_t, cfg.threshold_n, &mut rng))
        .collect();
    let pub_shares: Vec<_> = r1_outs.iter().map(|o| o.public_share.clone()).collect();
    let new_pk = dkg_combine_public_key(session, &pub_shares)?;
    let mut commits = BTreeMap::new();

    for p in 1..=cfg.threshold_n {
        let pid = p as u32;
        let inbox: Vec<_> = r1_outs.iter().map(|o| o.sub_shares[p - 1].clone()).collect();
        let sh = dkg_finalize_party(pid, &new_pk, &inbox)?;
        commits.insert(pid, compute_custodian_share_commitment(&sh));
        let mut csec = load_custodian_secrets(dir, pid)?;
        csec.track1_shares.insert(new_pk.key_id, sh);
        save_custodian_secrets(dir, &csec)?;
    }

    let manifest = publish_dkg_key_on_disk(dir, cfg, new_pk.clone(), commits)?;
    Ok((new_pk, manifest))
}

/// Dynamically enroll (rotate/re-activate) or revoke a device slot in `device_registry`,
/// updating `SourceRoster` + `SourceSecrets` and re-signing the hybrid PQ `ReleaseManifest`!
pub fn update_device_status_on_disk(
    dir: &Path,
    cfg: &MeshConfig,
    source_id: u32,
    new_status: DeviceStatus,
    rotate_device_keys: bool,
) -> Result<ReleaseManifest> {
    anyhow::ensure!(
        (source_id as usize) < COHORT_SIZE,
        "source_id {source_id} out of cohort bounds 0..{COHORT_SIZE}"
    );
    let mut pub_bundle = load_public_bundle(dir)?;
    let ca_sec = load_ca_secrets(dir)?;
    let mut src_sec = load_source_secrets(dir)?;

    if rotate_device_keys {
        let mut rng = rand::rng();
        let mut aead_key = [0u8; 16];
        let mut signing_seed = [0u8; 32];
        rng.fill_bytes(&mut aead_key);
        rng.fill_bytes(&mut signing_seed);
        let fresh = EnrolledSourceSecret {
            source_id,
            aead_key,
            signing_seed,
        };
        pub_bundle.roster.sources[source_id as usize] =
            fresh.public_record(cfg.epoch, cfg.deployment_tag);
        src_sec.enrolled_sources[source_id as usize] = fresh;
        save_source_secrets(dir, &src_sec)?;
    }

    pub_bundle.device_registry.insert(source_id, new_status);
    let now = now_unix_ms();
    let authority_sk = SigningKey::from_bytes(&ca_sec.authority_sk_seed);
    let new_manifest = ReleaseManifest {
        version: pub_bundle.manifest.version + 1,
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        not_before_ms: now.saturating_sub(5_000),
        expires_ms: now + 30 * 86_400_000,
        roster_digest: pub_bundle.roster.digest(),
        active_fhe_key_id: pub_bundle.fhe_keyring.active_key_id,
        previous_fhe_key_ids: pub_bundle.manifest.previous_fhe_key_ids.clone(),
        security_profile: pub_bundle.manifest.security_profile.clone(),
        ..Default::default()
    }
    .sign(&authority_sk);
    anyhow::ensure!(new_manifest.verify(now));
    pub_bundle.manifest = new_manifest.clone();
    save_public_bundle(dir, &pub_bundle)?;
    Ok(new_manifest)
}
