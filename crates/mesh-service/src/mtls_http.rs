//! Hardened Hybrid Post-Quantum mTLS Framed RPC Transport.
//!
//! Combines:
//! 1. Mutual TLS 1.3 authentication & ECDHE (`rustls 0.23` + `ring`, hot-reloading X.509 certs).
//! 2. Ephemeral IND-CCA2 Post-Quantum **ML-KEM-768** key exchange inside the mTLS tunnel.
//! 3. Session key derivation binding BOTH TLS 1.3 Exporter Keying Material (`RFC 8446`) AND
//!    the ML-KEM-768 shared secret via BLAKE3-KDF -> **NIST SP 800-232 Ascon-AEAD128** encryption
//!    of every RPC request and response (true hybrid PQ confidentiality against harvest-now-decrypt-later!).

use anyhow::{Context, Result};
use mesh_proto::{
    KEM_CT_BYTES, KEM_PK_BYTES, PqKem768, PqKemPublicKey, ascon_aead128_decrypt,
    ascon_aead128_encrypt,
};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const MAX_RPC_BYTES: usize = 24 * 1024 * 1024; // 24 MiB hard wire cap
const MAX_PATH_BYTES: usize = 512;
const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-SMESH-HYBRID-PQ-V1";

/// Bounded concurrency guard preventing thread/FD exhaustion on mTLS listeners.
#[derive(Clone)]
pub struct ConcurrencyGate {
    active: Arc<AtomicUsize>,
    max: usize,
}

pub struct ConcurrencyPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConcurrencyGate {
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max: max.max(1),
        }
    }

    pub fn try_acquire(&self) -> Option<ConcurrencyPermit> {
        let prev = self.active.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max {
            self.active.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(ConcurrencyPermit {
            active: self.active.clone(),
        })
    }
}

/// Derive directional hybrid PQ Ascon-AEAD128 keys + nonces from TLS 1.3 EKM + ML-KEM-768 SS.
fn derive_hybrid_session_keys(
    tls_ekm: &[u8; 32],
    pq_ss: &[u8; 32],
) -> ([u8; 16], [u8; 16], [u8; 16], [u8; 16]) {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-HYBRID-PQ-SESSION-V1\0");
    h.update(tls_ekm);
    h.update(pq_ss);
    let mut xof = h.finalize_xof();
    let mut mat = [0u8; 64];
    xof.fill(&mut mat);
    (
        mat[0..16].try_into().unwrap(),
        mat[16..32].try_into().unwrap(),
        mat[32..48].try_into().unwrap(),
        mat[48..64].try_into().unwrap(),
    )
}

#[cfg(test)]
pub fn serve_one_mtls_rpc<F>(
    tcp: TcpStream,
    server_cfg: Arc<ServerConfig>,
    handler: F,
) -> Result<()>
where
    F: FnOnce(&str, Vec<u8>) -> Result<Vec<u8>>,
{
    serve_one_mtls_rpc_timeout(tcp, server_cfg, Duration::from_secs(30), handler)
}

/// Complete mTLS + ephemeral ML-KEM-768 hybrid PQ handshake and serve one encrypted `(path, body)` RPC.
pub fn serve_one_mtls_rpc_timeout<F>(
    tcp: TcpStream,
    server_cfg: Arc<ServerConfig>,
    timeout: Duration,
    handler: F,
) -> Result<()>
where
    F: FnOnce(&str, Vec<u8>) -> Result<Vec<u8>>,
{
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let conn = ServerConnection::new(server_cfg)?;
    let mut tls = StreamOwned::new(conn, tcp);

    // 1. Ephemeral PQ ML-KEM-768 handshake inside mTLS tunnel
    let (kem_pk, kem_sk) = PqKem768::keygen();
    tls.write_all(&kem_pk.bytes)?;
    tls.flush()?;

    let mut kem_ct = [0u8; KEM_CT_BYTES];
    tls.read_exact(&mut kem_ct)?;
    let pq_ss = PqKem768::decaps(&kem_sk, &kem_ct)?;

    // 2. Bind ML-KEM-768 SS to TLS 1.3 Exporter Keying Material (true hybrid PQ session key!)
    let mut tls_ekm = [0u8; 32];
    tls.conn
        .export_keying_material(&mut tls_ekm, TLS_EXPORTER_LABEL, None)
        .map_err(|e| anyhow::anyhow!("TLS export_keying_material failed: {e:?}"))?;
    let (c2s_key, c2s_nonce, s2c_key, s2c_nonce) = derive_hybrid_session_keys(&tls_ekm, &pq_ss);

    // 3. Receive & Ascon-AEAD128 decrypt request frame
    let mut len_hdr = [0u8; 4];
    tls.read_exact(&mut len_hdr)?;
    let enc_len = u32::from_le_bytes(len_hdr) as usize;
    anyhow::ensure!(enc_len <= MAX_RPC_BYTES + 1024, "encrypted RPC exceeds cap");
    let mut ct = vec![0u8; enc_len];
    tls.read_exact(&mut ct)?;
    let mut tag = [0u8; 16];
    tls.read_exact(&mut tag)?;

    let plain_req = ascon_aead128_decrypt(&c2s_key, &c2s_nonce, b"SMESH-RPC-REQ-V1", &ct, &tag)
        .ok_or_else(|| anyhow::anyhow!("hybrid PQ request AEAD authentication failed"))?;
    anyhow::ensure!(plain_req.len() >= 6, "truncated decrypted RPC header");
    let path_len = u16::from_le_bytes(plain_req[0..2].try_into().unwrap()) as usize;
    let body_len = u32::from_le_bytes(plain_req[2..6].try_into().unwrap()) as usize;
    anyhow::ensure!(path_len <= MAX_PATH_BYTES && body_len <= MAX_RPC_BYTES);
    anyhow::ensure!(plain_req.len() == 6 + path_len + body_len);

    let path = String::from_utf8(plain_req[6..6 + path_len].to_vec())
        .context("invalid UTF-8 RPC path")?;
    let body = plain_req[6 + path_len..].to_vec();

    // 4. Execute handler & Ascon-AEAD128 encrypt response under hybrid PQ key
    let (status, resp_bytes) = match handler(&path, body) {
        Ok(b) => (0u8, b),
        Err(e) => (1u8, e.to_string().into_bytes()),
    };
    let mut plain_resp = Vec::with_capacity(5 + resp_bytes.len());
    plain_resp.push(status);
    plain_resp.extend_from_slice(&(resp_bytes.len() as u32).to_le_bytes());
    plain_resp.extend_from_slice(&resp_bytes);

    let (resp_ct, resp_tag) =
        ascon_aead128_encrypt(&s2c_key, &s2c_nonce, b"SMESH-RPC-RESP-V1", &plain_resp);
    let mut out = Vec::with_capacity(4 + resp_ct.len() + 16);
    out.extend_from_slice(&(resp_ct.len() as u32).to_le_bytes());
    out.extend_from_slice(&resp_ct);
    out.extend_from_slice(&resp_tag);
    tls.write_all(&out)?;
    tls.flush()?;
    Ok(())
}

#[cfg(test)]
pub fn call_mtls_rpc(
    addr: &str,
    client_cfg: Arc<ClientConfig>,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    call_mtls_rpc_timeout(addr, client_cfg, path, body, Duration::from_secs(30))
}

/// Client-side Hybrid PQ mTLS RPC call (mTLS 1.3 + ML-KEM-768 + Ascon-AEAD128).
pub fn call_mtls_rpc_timeout(
    addr: &str,
    client_cfg: Arc<ClientConfig>,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let sock = addr
        .to_socket_addrs()
        .with_context(|| format!("resolve mTLS addr {addr}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no socket addresses for {addr}"))?;
    let tcp = TcpStream::connect_timeout(&sock, timeout)
        .with_context(|| format!("connect mTLS {addr}"))?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let server_name = ServerName::try_from("localhost".to_string())?;
    let conn = ClientConnection::new(client_cfg, server_name)?;
    let mut tls = StreamOwned::new(conn, tcp);

    // 1. Ephemeral PQ ML-KEM-768 encapsulation inside mTLS tunnel
    let mut kem_pk_bytes = vec![0u8; KEM_PK_BYTES];
    tls.read_exact(&mut kem_pk_bytes)?;
    let (kem_ct, pq_ss) = PqKem768::encaps(&PqKemPublicKey {
        bytes: kem_pk_bytes,
    })?;
    tls.write_all(&kem_ct)?;
    tls.flush()?;

    // 2. Bind ML-KEM-768 SS to TLS 1.3 Exporter Keying Material
    let mut tls_ekm = [0u8; 32];
    tls.conn
        .export_keying_material(&mut tls_ekm, TLS_EXPORTER_LABEL, None)
        .map_err(|e| anyhow::anyhow!("TLS export_keying_material failed: {e:?}"))?;
    let (c2s_key, c2s_nonce, s2c_key, s2c_nonce) = derive_hybrid_session_keys(&tls_ekm, &pq_ss);

    // 3. Encrypt & send request
    let path_b = path.as_bytes();
    anyhow::ensure!(path_b.len() <= MAX_PATH_BYTES, "RPC path too long");
    anyhow::ensure!(body.len() <= MAX_RPC_BYTES, "RPC request body exceeds cap");
    let mut plain_req = Vec::with_capacity(6 + path_b.len() + body.len());
    plain_req.extend_from_slice(&(path_b.len() as u16).to_le_bytes());
    plain_req.extend_from_slice(&(body.len() as u32).to_le_bytes());
    plain_req.extend_from_slice(path_b);
    plain_req.extend_from_slice(body);

    let (req_ct, req_tag) =
        ascon_aead128_encrypt(&c2s_key, &c2s_nonce, b"SMESH-RPC-REQ-V1", &plain_req);
    let mut wire = Vec::with_capacity(4 + req_ct.len() + 16);
    wire.extend_from_slice(&(req_ct.len() as u32).to_le_bytes());
    wire.extend_from_slice(&req_ct);
    wire.extend_from_slice(&req_tag);
    tls.write_all(&wire)?;
    tls.flush()?;

    // 4. Read & decrypt response
    let mut len_hdr = [0u8; 4];
    tls.read_exact(&mut len_hdr)?;
    let enc_len = u32::from_le_bytes(len_hdr) as usize;
    anyhow::ensure!(enc_len <= MAX_RPC_BYTES + 1024, "encrypted response exceeds cap");
    let mut resp_ct = vec![0u8; enc_len];
    tls.read_exact(&mut resp_ct)?;
    let mut resp_tag = [0u8; 16];
    tls.read_exact(&mut resp_tag)?;

    let plain_resp =
        ascon_aead128_decrypt(&s2c_key, &s2c_nonce, b"SMESH-RPC-RESP-V1", &resp_ct, &resp_tag)
            .ok_or_else(|| anyhow::anyhow!("hybrid PQ response AEAD authentication failed"))?;
    anyhow::ensure!(plain_resp.len() >= 5, "truncated decrypted response");
    let status = plain_resp[0];
    let len = u32::from_le_bytes(plain_resp[1..5].try_into().unwrap()) as usize;
    anyhow::ensure!(plain_resp.len() == 5 + len);
    let payload = plain_resp[5..].to_vec();

    if status != 0 {
        anyhow::bail!(
            "mTLS RPC {path} error: {}",
            String::from_utf8_lossy(&payload)
        );
    }
    Ok(payload)
}
