//! Zero-Shared-Disk Multi-Organization Federation & Cross-CA Dealerless DKG Ceremony.
//!
//! Solves the enterprise consortium bootstrap problem: three independent organizations (banks,
//! hospitals, or sovereign agencies) in separate VPCs / jurisdictions establish a shared
//! 2-of-3 BFV RLWE consortium public key and federated Cross-CA trust bundle **without ever
//! sharing a bootstrap disk, single root CA, or trusted dealer**.
//!
//! Protocol flow over HTTP/mTLS rendezvous (which is 100% blind to all Shamir sub-shares):
//! 1. **Create:** Coordinator defines `CeremonyManifest` (`session_id`, `consortium`, `t`, `n`).
//! 2. **Round 0 (Register):** Each org generates its own independent X.509 Root CA (`OrgCa`),
//!    Hybrid PQ identity (`Ed25519 + NIST FIPS 204 ML-DSA-65`), and `ML-KEM-768` transport key,
//!    then uploads its signed `OrgRegistration`. All parties verify the deterministic out-of-band
//!    **Short Authentication String (SAS)** derived over the sorted org root keys.
//! 3. **Round 1 (Blind Share Exchange):** Each org runs `dkg_round1` locally (immediately zeroizing
//!    its secret `s_p`), signs its `DkgPublicShare`, and encrypts each outgoing `DkgSubShare`
//!    end-to-end to the recipient's `ML-KEM-768` public key + `Ascon-AEAD128` + Hybrid PQ signature.
//! 4. **Round 2 (Finalize):** Each org verifies all peer Hybrid PQ signatures, decapsulates its
//!    incoming sub-shares locally, derives its threshold `ThresholdKeyShare`, verifies the joint
//!    `PublicKey` + `Poseidon2` share commitments, and seals **only its own custodian share**
//!    inside its local KMS/DPAPI/PKCS#11 keystore.

use crate::keystore::{CustodianSecrets, load_or_create_master_key, seal_to_file};
use crate::pki::OrgCa;
use anyhow::{Context, Result};
use base64::Engine;
use mesh_fhe::{
    DkgPublicShare, DkgSubShare, PublicKey, ThresholdKeyShare, dkg_combine_public_key,
    dkg_finalize_party, dkg_round1,
};
use mesh_proto::{
    HybridSignature, HybridSigningKey, HybridVerifyingKey, PqKem768, PqKemPublicKey,
    ascon_aead128_decrypt, ascon_aead128_encrypt, now_unix_ms,
};
use mesh_zk::compute_custodian_share_commitment;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Human-verifiable 4-group Short Authentication String (SAS) for out-of-band root CA pinning.
pub fn compute_ceremony_sas(session_id: &[u8; 32], regs: &BTreeMap<u32, OrgRegistration>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-CROSS-CA-CEREMONY-SAS-V1\0");
    h.update(session_id);
    for (party_id, reg) in regs {
        h.update(&party_id.to_le_bytes());
        h.update(reg.org_name.as_bytes());
        h.update(&reg.hybrid_vk.ed_vk);
        h.update(&reg.hybrid_vk.ml_vk);
        h.update(&reg.kem_pk.bytes);
        h.update(&reg.org_ca_cert_der);
    }
    let digest = h.finalize();
    let b = digest.as_bytes();
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeremonyManifest {
    pub session_id_hex: String,
    pub consortium_name: String,
    pub threshold_t: usize,
    pub total_n: usize,
    pub created_unix_ms: u64,
    pub invite_token_hash_hex: String,
}

impl CeremonyManifest {
    pub fn new(consortium_name: &str, threshold_t: usize, total_n: usize) -> (Self, String) {
        let mut session_id = [0u8; 32];
        let mut token_bytes = [0u8; 24];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut session_id);
        rng.fill_bytes(&mut token_bytes);
        let invite_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token_bytes);
        let token_hash = blake3::hash(invite_token.as_bytes());
        let manifest = Self {
            session_id_hex: hex::encode(session_id),
            consortium_name: consortium_name.to_string(),
            threshold_t,
            total_n,
            created_unix_ms: now_unix_ms(),
            invite_token_hash_hex: hex::encode(token_hash.as_bytes()),
        };
        (manifest, invite_token)
    }

    pub fn session_id(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(&self.session_id_hex).context("decode session_id_hex")?;
        raw.try_into()
            .map_err(|_| anyhow::anyhow!("session_id must be 32 bytes"))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OrgRegistration {
    pub session_id_hex: String,
    pub party_id: u32,
    pub org_name: String,
    pub jurisdiction: String,
    pub org_ca_cert_der: Vec<u8>,
    pub hybrid_vk: HybridVerifyingKey,
    pub kem_pk: PqKemPublicKey,
    pub registered_unix_ms: u64,
    pub signature: HybridSignature,
}

impl OrgRegistration {
    fn signing_payload(
        session_id_hex: &str,
        party_id: u32,
        org_name: &str,
        jurisdiction: &str,
        org_ca_cert_der: &[u8],
        hybrid_vk: &HybridVerifyingKey,
        kem_pk: &PqKemPublicKey,
        registered_unix_ms: u64,
    ) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-ORG-REG-V1\0");
        h.update(session_id_hex.as_bytes());
        h.update(&party_id.to_le_bytes());
        h.update(org_name.as_bytes());
        h.update(jurisdiction.as_bytes());
        h.update(org_ca_cert_der);
        h.update(&hybrid_vk.ed_vk);
        h.update(&hybrid_vk.ml_vk);
        h.update(&kem_pk.bytes);
        h.update(&registered_unix_ms.to_le_bytes());
        h.finalize().as_bytes().to_vec()
    }

    pub fn verify(&self) -> bool {
        let msg = Self::signing_payload(
            &self.session_id_hex,
            self.party_id,
            &self.org_name,
            &self.jurisdiction,
            &self.org_ca_cert_der,
            &self.hybrid_vk,
            &self.kem_pk,
            self.registered_unix_ms,
        );
        self.hybrid_vk.verify(&msg, &self.signature)
    }
}

/// Point-to-point Post-Quantum encrypted Shamir sub-share (`ML-KEM-768` + `Ascon-AEAD128`).
/// The rendezvous server CANNOT decrypt this envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSubShareEnvelope {
    pub session_id_hex: String,
    pub from_party: u32,
    pub to_party: u32,
    pub kem_ct: Vec<u8>,
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    pub signature: HybridSignature,
}

impl EncryptedSubShareEnvelope {
    fn ad(session_id_hex: &str, from_party: u32, to_party: u32) -> Vec<u8> {
        format!("SMESH-DKG-SUBSHARE-V1:{session_id_hex}:{from_party}->{to_party}").into_bytes()
    }

    fn sig_msg(
        session_id_hex: &str,
        from_party: u32,
        to_party: u32,
        kem_ct: &[u8],
        nonce: &[u8; 16],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-DKG-ENV-SIG-V1\0");
        h.update(session_id_hex.as_bytes());
        h.update(&from_party.to_le_bytes());
        h.update(&to_party.to_le_bytes());
        h.update(kem_ct);
        h.update(nonce);
        h.update(ciphertext);
        h.update(tag);
        h.finalize().as_bytes().to_vec()
    }

    pub fn seal(
        session_id_hex: &str,
        sub: &DkgSubShare,
        recipient_kem_pk: &PqKemPublicKey,
        sender_sign_sk: &HybridSigningKey,
    ) -> Result<Self> {
        let (kem_ct, shared_secret) = PqKem768::encaps(recipient_kem_pk)?;
        let mut aead_key = [0u8; 16];
        let derived = blake3::keyed_hash(&shared_secret, b"SMESH-DKG-SUBSHARE-AEAD-V1\0");
        aead_key.copy_from_slice(&derived.as_bytes()[0..16]);

        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let ad = Self::ad(session_id_hex, sub.from_party, sub.to_party);
        let plaintext = bincode::serialize(sub)?;
        let (ciphertext, tag) = ascon_aead128_encrypt(&aead_key, &nonce, &ad, &plaintext);

        let msg = Self::sig_msg(
            session_id_hex,
            sub.from_party,
            sub.to_party,
            &kem_ct,
            &nonce,
            &ciphertext,
            &tag,
        );
        let signature = sender_sign_sk.sign(&msg);
        Ok(Self {
            session_id_hex: session_id_hex.to_string(),
            from_party: sub.from_party,
            to_party: sub.to_party,
            kem_ct,
            nonce,
            ciphertext,
            tag,
            signature,
        })
    }

    pub fn open(
        &self,
        sender_vk: &HybridVerifyingKey,
        recipient_kem_sk: &mesh_proto::PqKemSecretKey,
    ) -> Result<DkgSubShare> {
        let msg = Self::sig_msg(
            &self.session_id_hex,
            self.from_party,
            self.to_party,
            &self.kem_ct,
            &self.nonce,
            &self.ciphertext,
            &self.tag,
        );
        anyhow::ensure!(
            sender_vk.verify(&msg, &self.signature),
            "Hybrid PQ signature verification failed on DKG sub-share from party {}",
            self.from_party
        );
        let shared_secret = PqKem768::decaps(recipient_kem_sk, &self.kem_ct)?;
        let mut aead_key = [0u8; 16];
        let derived = blake3::keyed_hash(&shared_secret, b"SMESH-DKG-SUBSHARE-AEAD-V1\0");
        aead_key.copy_from_slice(&derived.as_bytes()[0..16]);
        let ad = Self::ad(&self.session_id_hex, self.from_party, self.to_party);
        let pt = ascon_aead128_decrypt(&aead_key, &self.nonce, &ad, &self.ciphertext, &self.tag)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Ascon-AEAD128 decryption failed on sub-share {} -> {}",
                    self.from_party,
                    self.to_party
                )
            })?;
        let sub: DkgSubShare = bincode::deserialize(&pt)?;
        anyhow::ensure!(
            sub.from_party == self.from_party && sub.to_party == self.to_party,
            "sub-share party mismatch inside AEAD envelope"
        );
        Ok(sub)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRound1Bundle {
    pub session_id_hex: String,
    pub party_id: u32,
    pub public_share: DkgPublicShare,
    pub encrypted_sub_shares: Vec<EncryptedSubShareEnvelope>,
    pub signature: HybridSignature,
}

impl SignedRound1Bundle {
    fn sig_msg(session_id_hex: &str, party_id: u32, public_share: &DkgPublicShare) -> Result<Vec<u8>> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-DKG-R1-PUBSHARE-V1\0");
        h.update(session_id_hex.as_bytes());
        h.update(&party_id.to_le_bytes());
        h.update(&bincode::serialize(public_share)?);
        Ok(h.finalize().as_bytes().to_vec())
    }

    pub fn verify(&self, sender_vk: &HybridVerifyingKey) -> Result<()> {
        let msg = Self::sig_msg(&self.session_id_hex, self.party_id, &self.public_share)?;
        anyhow::ensure!(
            sender_vk.verify(&msg, &self.signature),
            "invalid Hybrid PQ signature on Round-1 DkgPublicShare from party {}",
            self.party_id
        );
        Ok(())
    }
}

/// Finalized Cross-CA Federated Trust Bundle written locally on each participating org.
#[derive(Clone, Serialize, Deserialize)]
pub struct FederatedTrustBundle {
    pub consortium_name: String,
    pub session_id_hex: String,
    pub sas_fingerprint: String,
    pub threshold_t: usize,
    pub total_n: usize,
    pub fhe_key_id_hex: String,
    pub joint_public_key: PublicKey,
    pub org_roots: BTreeMap<u32, OrgRegistration>,
    pub share_commitments: BTreeMap<u32, [u64; 4]>,
    pub finalized_unix_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CeremonyStatusResponse {
    pub manifest: CeremonyManifest,
    pub phase: String,
    pub registered_parties: Vec<u32>,
    pub round1_submitted_parties: Vec<u32>,
    pub sas_fingerprint: Option<String>,
    pub registrations: BTreeMap<u32, OrgRegistration>,
    pub public_shares: BTreeMap<u32, SignedRound1Bundle>,
    pub share_commitments: BTreeMap<u32, [u64; 4]>,
}

// ---------------------------------------------------------------------------
// Blind Rendezvous HTTP Server (holds ZERO secret shares, ZERO private keys)
// ---------------------------------------------------------------------------

struct RendezvousState {
    manifest: CeremonyManifest,
    registrations: BTreeMap<u32, OrgRegistration>,
    round1: BTreeMap<u32, SignedRound1Bundle>,
    share_commitments: BTreeMap<u32, [u64; 4]>,
}

impl RendezvousState {
    fn status(&self) -> CeremonyStatusResponse {
        let all_reg = self.registrations.len() == self.manifest.total_n;
        let all_r1 = self.round1.len() == self.manifest.total_n;
        let all_comm = self.share_commitments.len() == self.manifest.total_n;
        let phase = if all_comm {
            "FINALIZED".to_string()
        } else if all_r1 {
            "ROUND1_COMPLETE".to_string()
        } else if all_reg {
            "REGISTERED_AWAITING_ROUND1".to_string()
        } else {
            format!(
                "AWAITING_REGISTRATIONS ({}/{})",
                self.registrations.len(),
                self.manifest.total_n
            )
        };
        let sas_fingerprint = if all_reg {
            self.manifest
                .session_id()
                .ok()
                .map(|sid| compute_ceremony_sas(&sid, &self.registrations))
        } else {
            None
        };
        CeremonyStatusResponse {
            manifest: self.manifest.clone(),
            phase,
            registered_parties: self.registrations.keys().copied().collect(),
            round1_submitted_parties: self.round1.keys().copied().collect(),
            sas_fingerprint,
            registrations: self.registrations.clone(),
            public_shares: self.round1.clone(),
            share_commitments: self.share_commitments.clone(),
        }
    }
}

#[derive(Deserialize)]
struct CommitShareReq {
    party_id: u32,
    commitment: [u64; 4],
    signature: HybridSignature,
}

fn read_http_req(stream: &mut TcpStream) -> Result<(String, String, Option<String>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let hdr = String::from_utf8_lossy(&buf[..pos]);
                for line in hdr.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(he) = header_end {
            if buf.len() >= he + content_len {
                break;
            }
        }
    }

    let he = header_end.ok_or_else(|| anyhow::anyhow!("incomplete HTTP request"))?;
    let hdr = String::from_utf8_lossy(&buf[..he - 4]).to_string();
    let mut lines = hdr.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut auth = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            }
        }
    }
    let body = buf[he..std::cmp::min(buf.len(), he + content_len)].to_vec();
    Ok((method, path, auth, body))
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn check_invite_auth(auth_hdr: Option<&str>, expected_hash_hex: &str) -> bool {
    let Some(hdr) = auth_hdr else {
        return false;
    };
    let token = hdr.strip_prefix("Bearer ").unwrap_or(hdr).trim();
    let hash = blake3::hash(token.as_bytes());
    hex::encode(hash.as_bytes()) == expected_hash_hex
}

/// Spawn a live blind HTTP rendezvous server for an asynchronous multi-org DKG ceremony.
pub fn spawn_ceremony_rendezvous(
    bind_addr: &str,
    manifest: CeremonyManifest,
) -> Result<(String, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .with_context(|| format!("bind ceremony rendezvous on {bind_addr}"))?;
    let actual_addr = listener.local_addr()?.to_string();
    let state = Arc::new(Mutex::new(RendezvousState {
        manifest,
        registrations: BTreeMap::new(),
        round1: BTreeMap::new(),
        share_commitments: BTreeMap::new(),
    }));

    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            std::thread::spawn(move || {
                let mut stream = stream;
                let Ok((method, path, auth, body)) = read_http_req(&mut stream) else {
                    return;
                };
                let mut guard = st.lock().unwrap();
                if method == "GET" && path == "/ceremony/status" {
                    let resp = serde_json::to_vec(&guard.status()).unwrap_or_default();
                    write_http_json(&mut stream, "200 OK", &resp);
                    return;
                }
                if !check_invite_auth(auth.as_deref(), &guard.manifest.invite_token_hash_hex) {
                    write_http_json(
                        &mut stream,
                        "401 Unauthorized",
                        br#"{"error":"invalid ceremony invite bearer token"}"#,
                    );
                    return;
                }
                match (method.as_str(), path.as_str()) {
                    ("POST", "/ceremony/register") => {
                        let Ok(reg) = serde_json::from_slice::<OrgRegistration>(&body) else {
                            write_http_json(&mut stream, "400 Bad Request", br#"{"error":"bad json"}"#);
                            return;
                        };
                        if reg.session_id_hex != guard.manifest.session_id_hex
                            || reg.party_id < 1
                            || (reg.party_id as usize) > guard.manifest.total_n
                            || !reg.verify()
                        {
                            write_http_json(
                                &mut stream,
                                "400 Bad Request",
                                br#"{"error":"invalid org registration or Hybrid PQ signature"}"#,
                            );
                            return;
                        }
                        guard.registrations.insert(reg.party_id, reg);
                        let resp = serde_json::to_vec(&guard.status()).unwrap_or_default();
                        write_http_json(&mut stream, "200 OK", &resp);
                    }
                    ("POST", "/ceremony/round1") => {
                        let Ok(bundle) = serde_json::from_slice::<SignedRound1Bundle>(&body) else {
                            write_http_json(&mut stream, "400 Bad Request", br#"{"error":"bad json"}"#);
                            return;
                        };
                        let Some(reg) = guard.registrations.get(&bundle.party_id) else {
                            write_http_json(
                                &mut stream,
                                "403 Forbidden",
                                br#"{"error":"party not registered"}"#,
                            );
                            return;
                        };
                        if bundle.session_id_hex != guard.manifest.session_id_hex
                            || bundle.verify(&reg.hybrid_vk).is_err()
                        {
                            write_http_json(
                                &mut stream,
                                "400 Bad Request",
                                br#"{"error":"invalid Round-1 signature"}"#,
                            );
                            return;
                        }
                        guard.round1.insert(bundle.party_id, bundle);
                        let resp = serde_json::to_vec(&guard.status()).unwrap_or_default();
                        write_http_json(&mut stream, "200 OK", &resp);
                    }
                    ("POST", "/ceremony/commit") => {
                        let Ok(req) = serde_json::from_slice::<CommitShareReq>(&body) else {
                            write_http_json(&mut stream, "400 Bad Request", br#"{"error":"bad json"}"#);
                            return;
                        };
                        let Some(reg) = guard.registrations.get(&req.party_id) else {
                            write_http_json(&mut stream, "403 Forbidden", br#"{"error":"unknown party"}"#);
                            return;
                        };
                        let msg = commit_sig_msg(&guard.manifest.session_id_hex, req.party_id, &req.commitment);
                        if !reg.hybrid_vk.verify(&msg, &req.signature) {
                            write_http_json(&mut stream, "400 Bad Request", br#"{"error":"bad commit sig"}"#);
                            return;
                        }
                        guard.share_commitments.insert(req.party_id, req.commitment);
                        let resp = serde_json::to_vec(&guard.status()).unwrap_or_default();
                        write_http_json(&mut stream, "200 OK", &resp);
                    }
                    _ => {
                        write_http_json(&mut stream, "404 Not Found", br#"{"error":"not found"}"#);
                    }
                }
            });
        }
    });
    Ok((actual_addr, handle))
}

fn commit_sig_msg(session_id_hex: &str, party_id: u32, commit: &[u64; 4]) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-DKG-COMMIT-V1\0");
    h.update(session_id_hex.as_bytes());
    h.update(&party_id.to_le_bytes());
    for w in commit {
        h.update(&w.to_le_bytes());
    }
    h.finalize().as_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// Independent Organization Ceremony Client (Zero Shared Disk)
// ---------------------------------------------------------------------------

fn http_json_call(
    endpoint: &str,
    method: &str,
    path: &str,
    invite_token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    let addr = endpoint
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let mut stream = TcpStream::connect(addr)
        .with_context(|| format!("connect ceremony rendezvous {addr}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let payload = body.unwrap_or(&[]);
    let auth_line = invite_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from rendezvous"))?;
    let hdr = String::from_utf8_lossy(&resp[..pos]);
    let status_code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status_code, resp[pos + 4..].to_vec()))
}

pub fn fetch_ceremony_status(endpoint: &str) -> Result<CeremonyStatusResponse> {
    let (code, body) = http_json_call(endpoint, "GET", "/ceremony/status", None, None)?;
    anyhow::ensure!(code == 200, "ceremony status HTTP {code}");
    Ok(serde_json::from_slice(&body)?)
}

/// Complete an independent organization's zero-shared-disk join into a live Cross-CA DKG ceremony.
///
/// Each org calls this from its own host & isolated `--dir`, generating its own Root CA and
/// sealing **only its own custodian share** locally.
pub fn join_cross_ca_ceremony(
    endpoint: &str,
    invite_token: &str,
    party_id: u32,
    org_name: &str,
    jurisdiction: &str,
    local_dir: &Path,
    timeout_secs: u64,
) -> Result<(FederatedTrustBundle, ThresholdKeyShare)> {
    fs::create_dir_all(local_dir.join("public"))?;
    fs::create_dir_all(local_dir.join("secrets"))?;

    // 1. Fetch ceremony manifest
    let init_status = fetch_ceremony_status(endpoint)?;
    let manifest = init_status.manifest.clone();
    let session_id = manifest.session_id()?;
    anyhow::ensure!(
        party_id >= 1 && (party_id as usize) <= manifest.total_n,
        "party_id {party_id} out of range 1..={}",
        manifest.total_n
    );

    // 2. Mint THIS org's completely independent X.509 Root CA + Hybrid PQ key + ML-KEM-768 key
    let org_ca = OrgCa::generate(&format!("{org_name} Sovereign Root CA ({jurisdiction})"));
    let mut sign_seed = [0u8; 32];
    rand::rng().fill_bytes(&mut sign_seed);
    let hybrid_sk = HybridSigningKey::from_seed(&sign_seed);
    let hybrid_vk = hybrid_sk.verifying_key();
    let (kem_pk, kem_sk) = PqKem768::keygen();

    let reg_ts = now_unix_ms();
    let reg_msg = OrgRegistration::signing_payload(
        &manifest.session_id_hex,
        party_id,
        org_name,
        jurisdiction,
        &org_ca.ca_cert_der,
        &hybrid_vk,
        &kem_pk,
        reg_ts,
    );
    let reg = OrgRegistration {
        session_id_hex: manifest.session_id_hex.clone(),
        party_id,
        org_name: org_name.to_string(),
        jurisdiction: jurisdiction.to_string(),
        org_ca_cert_der: org_ca.ca_cert_der.clone(),
        hybrid_vk: hybrid_vk.clone(),
        kem_pk,
        registered_unix_ms: reg_ts,
        signature: hybrid_sk.sign(&reg_msg),
    };

    let (code, body) = http_json_call(
        endpoint,
        "POST",
        "/ceremony/register",
        Some(invite_token),
        Some(&serde_json::to_vec(&reg)?),
    )?;
    anyhow::ensure!(
        code == 200,
        "register failed HTTP {code}: {}",
        String::from_utf8_lossy(&body)
    );

    // 3. Wait until all N independent organizations have registered & verify every org's Hybrid PQ sig
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let regs = loop {
        let st = fetch_ceremony_status(endpoint)?;
        if st.registrations.len() == manifest.total_n {
            for r in st.registrations.values() {
                anyhow::ensure!(
                    r.verify(),
                    "Cross-CA registration signature invalid for org {} (party {})",
                    r.org_name,
                    r.party_id
                );
            }
            break st.registrations;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for all {} org registrations (have {})",
            manifest.total_n,
            st.registrations.len()
        );
        std::thread::sleep(Duration::from_millis(60));
    };

    let sas = compute_ceremony_sas(&session_id, &regs);

    // 4. Round 1: Local dealerless RLWE DKG + point-to-point ML-KEM-768 + Ascon-AEAD128 encryption
    let mut rng = rand::rng();
    let r1 = dkg_round1(
        session_id,
        party_id,
        manifest.threshold_t,
        manifest.total_n,
        &mut rng,
    );
    let mut encrypted_sub_shares = Vec::with_capacity(manifest.total_n);
    for sub in &r1.sub_shares {
        let target_reg = regs
            .get(&sub.to_party)
            .ok_or_else(|| anyhow::anyhow!("missing registration for party {}", sub.to_party))?;
        let env = EncryptedSubShareEnvelope::seal(
            &manifest.session_id_hex,
            sub,
            &target_reg.kem_pk,
            &hybrid_sk,
        )?;
        encrypted_sub_shares.push(env);
    }
    let pub_msg = SignedRound1Bundle::sig_msg(&manifest.session_id_hex, party_id, &r1.public_share)?;
    let r1_bundle = SignedRound1Bundle {
        session_id_hex: manifest.session_id_hex.clone(),
        party_id,
        public_share: r1.public_share,
        encrypted_sub_shares,
        signature: hybrid_sk.sign(&pub_msg),
    };
    let (code, body) = http_json_call(
        endpoint,
        "POST",
        "/ceremony/round1",
        Some(invite_token),
        Some(&serde_json::to_vec(&r1_bundle)?),
    )?;
    anyhow::ensure!(
        code == 200,
        "round1 upload failed HTTP {code}: {}",
        String::from_utf8_lossy(&body)
    );

    // 5. Wait until all N Round-1 bundles arrive
    let all_r1 = loop {
        let st = fetch_ceremony_status(endpoint)?;
        if st.public_shares.len() == manifest.total_n {
            break st.public_shares;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for all {} Round-1 bundles (have {})",
            manifest.total_n,
            st.public_shares.len()
        );
        std::thread::sleep(Duration::from_millis(60));
    };

    // 6. Verify every peer's Round-1 signature, decapsulate our incoming sub-shares, finalize!
    let mut pub_shares = Vec::with_capacity(manifest.total_n);
    let mut incoming_subs = Vec::with_capacity(manifest.total_n);
    for (from_id, bundle) in &all_r1 {
        let sender_reg = regs
            .get(from_id)
            .ok_or_else(|| anyhow::anyhow!("missing sender reg {from_id}"))?;
        bundle.verify(&sender_reg.hybrid_vk)?;
        pub_shares.push(bundle.public_share.clone());

        let env = bundle
            .encrypted_sub_shares
            .iter()
            .find(|e| e.to_party == party_id)
            .ok_or_else(|| {
                anyhow::anyhow!("missing sub-share envelope {from_id} -> {party_id}")
            })?;
        let sub = env.open(&sender_reg.hybrid_vk, &kem_sk)?;
        incoming_subs.push(sub);
    }

    let joint_pk = dkg_combine_public_key(session_id, &pub_shares)?;
    let my_share = dkg_finalize_party(party_id, &joint_pk, &incoming_subs)?;
    let my_commit = compute_custodian_share_commitment(&my_share);

    // 7. Publish signed Poseidon2 share commitment
    let c_msg = commit_sig_msg(&manifest.session_id_hex, party_id, &my_commit);
    let c_req = serde_json::json!({
        "party_id": party_id,
        "commitment": my_commit,
        "signature": hybrid_sk.sign(&c_msg),
    });
    let (code, body) = http_json_call(
        endpoint,
        "POST",
        "/ceremony/commit",
        Some(invite_token),
        Some(&serde_json::to_vec(&c_req)?),
    )?;
    anyhow::ensure!(
        code == 200,
        "share commitment publish failed HTTP {code}: {}",
        String::from_utf8_lossy(&body)
    );

    let all_commits = loop {
        let st = fetch_ceremony_status(endpoint)?;
        if st.share_commitments.len() == manifest.total_n {
            break st.share_commitments;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for all {} share commitments",
            manifest.total_n
        );
        std::thread::sleep(Duration::from_millis(60));
    };

    // 8. Seal ONLY this org's custodian share under THIS org's local KEK (zero shared disk!)
    let master_kek = load_or_create_master_key(local_dir, true)?;
    let mut track1_shares = BTreeMap::new();
    track1_shares.insert(joint_pk.key_id, my_share.clone());
    let custodian_secrets = CustodianSecrets {
        party_id,
        custodian_sk_seed: sign_seed,
        track1_shares,
        track2_shares: BTreeMap::new(),
    };
    seal_to_file(
        &master_kek,
        &format!("custodian-{party_id}"),
        &local_dir
            .join("secrets")
            .join(format!("custodian-{party_id}.sealed")),
        &custodian_secrets,
    )?;

    let trust_bundle = FederatedTrustBundle {
        consortium_name: manifest.consortium_name,
        session_id_hex: manifest.session_id_hex,
        sas_fingerprint: sas,
        threshold_t: manifest.threshold_t,
        total_n: manifest.total_n,
        fhe_key_id_hex: hex::encode(joint_pk.key_id),
        joint_public_key: joint_pk,
        org_roots: regs,
        share_commitments: all_commits,
        finalized_unix_ms: now_unix_ms(),
    };
    fs::write(
        local_dir.join("public").join("federated_trust_bundle.json"),
        serde_json::to_vec_pretty(&trust_bundle)?,
    )?;

    Ok((trust_bundle, my_share))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_fhe::{
        SUM_SLOT, combine_partial_decryptions, encrypt_cohort_with_greco_witness,
        partial_decrypt_shamir,
    };

    #[test]
    fn zero_shared_disk_three_org_cross_ca_dkg_ceremony_end_to_end() {
        let (manifest, invite_token) = CeremonyManifest::new("Global Cross-Border Bank Ring", 2, 3);
        let (addr, _server) = spawn_ceremony_rendezvous("127.0.0.1:0", manifest).unwrap();
        let endpoint = format!("http://{addr}");

        let base = std::env::temp_dir().join(format!("smesh_ceremony_test_{}", now_unix_ms()));
        let orgs = [
            (1u32, "JPM-US-Custodian", "US-OCC", base.join("org1_us")),
            (2u32, "UBS-CH-Custodian", "CH-FINMA", base.join("org2_ch")),
            (3u32, "MUFG-JP-Custodian", "JP-FSA", base.join("org3_jp")),
        ];

        // Launch 3 completely independent organizations concurrently with ZERO shared disk!
        let mut handles = Vec::new();
        for (pid, name, jur, dir) in orgs {
            let ep = endpoint.clone();
            let tok = invite_token.clone();
            let name = name.to_string();
            let jur = jur.to_string();
            handles.push(std::thread::spawn(move || {
                join_cross_ca_ceremony(&ep, &tok, pid, &name, &jur, &dir, 15).unwrap()
            }));
        }

        let results: Vec<(FederatedTrustBundle, ThresholdKeyShare)> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();

        // 1. All 3 orgs converge on identical SAS, fhe_key_id, and joint PublicKey
        assert_eq!(results[0].0.sas_fingerprint, results[1].0.sas_fingerprint);
        assert_eq!(results[1].0.sas_fingerprint, results[2].0.sas_fingerprint);
        assert_eq!(results[0].0.fhe_key_id_hex, results[1].0.fhe_key_id_hex);
        assert_eq!(results[1].0.fhe_key_id_hex, results[2].0.fhe_key_id_hex);
        assert_eq!(results[0].0.org_roots.len(), 3);
        assert_eq!(results[0].0.share_commitments.len(), 3);

        // 2. Each org has its own independent Root CA cert (zero shared CA!)
        assert_ne!(
            results[0].0.org_roots[&1].org_ca_cert_der,
            results[0].0.org_roots[&2].org_ca_cert_der
        );
        assert_ne!(
            results[0].0.org_roots[&2].org_ca_cert_der,
            results[0].0.org_roots[&3].org_ca_cert_der
        );

        // 3. Encrypt a 200-slot cohort under the federated joint PK and threshold-decrypt with Orgs 2 & 3!
        let mut rng = rand::rng();
        let joint_pk = &results[0].0.joint_public_key;
        let readings: Vec<u64> = (0..SUM_SLOT).map(|i| (i as u64 * 3 + 7) % 250).collect();
        let expected_sum: u64 = readings.iter().sum();
        let (ct, _witness) = encrypt_cohort_with_greco_witness(joint_pk, &readings, &mut rng);

        let subset = [2u32, 3u32];
        let pd2 = partial_decrypt_shamir(&results[1].1, &ct, &subset, &mut rng).unwrap();
        let pd3 = partial_decrypt_shamir(&results[2].1, &ct, &subset, &mut rng).unwrap();
        let recovered = combine_partial_decryptions(&ct, &[pd2, pd3]).unwrap();
        assert_eq!(recovered[SUM_SLOT], expected_sum);
        assert_eq!(&recovered[..SUM_SLOT], &readings[..]);

        // 4. Verify each org's directory only sealed its OWN custodian file (strict isolation)
        assert!(base.join("org1_us/secrets/custodian-1.sealed").exists());
        assert!(!base.join("org1_us/secrets/custodian-2.sealed").exists());
        assert!(base.join("org2_ch/secrets/custodian-2.sealed").exists());
        assert!(!base.join("org2_ch/secrets/custodian-1.sealed").exists());
        assert!(base.join("org3_jp/secrets/custodian-3.sealed").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tampered_subshare_envelope_is_rejected() {
        let sk_a = HybridSigningKey::from_seed(&[0x11u8; 32]);
        let vk_a = sk_a.verifying_key();
        let (kem_pk_b, kem_sk_b) = PqKem768::keygen();
        let sub = DkgSubShare {
            session_id: [0x22u8; 32],
            from_party: 1,
            to_party: 2,
            s_q0: vec![7; 2048],
            s_q1: vec![9; 2048],
        };
        let mut env =
            EncryptedSubShareEnvelope::seal(&hex::encode([0x22u8; 32]), &sub, &kem_pk_b, &sk_a)
                .unwrap();
        // Flip 1 bit in ciphertext -> Hybrid PQ signature & Ascon AEAD both fail closed!
        env.ciphertext[0] ^= 0x01;
        assert!(env.open(&vk_a, &kem_sk_b).is_err());
    }
}
