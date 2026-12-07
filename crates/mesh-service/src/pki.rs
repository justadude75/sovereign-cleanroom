//! Pure-Rust RFC 5280 X.509 v3 Ed25519 PKI + Hot-Reloading `rustls 0.23` mTLS Resolver.
//!
//! Generates organization Root CA + short-lived auto-rotating workload certificates (`source`,
//! `gateway`, `recipient`) with `BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`, and
//! `SubjectAltName` (DNS:localhost + IP:127.0.0.1), enabling zero-downtime live mTLS rotation!

use anyhow::{Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use rustls::client::ResolvesClientCert;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal RFC 5280 ASN.1 DER encoder (Ed25519 OID 1.3.101.112)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x30, &buf)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x31, &buf)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = be[first_nz..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0x00);
    }
    der_tlv(0x02, &bytes)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + bytes.len());
    buf.push(0x00);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

// OID 1.3.101.112 (id-Ed25519)
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
// OID 2.5.4.3 (CN)
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
// OID 2.5.29.19 (basicConstraints)
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
// OID 2.5.29.15 (keyUsage)
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
// OID 2.5.29.37 (extKeyUsage)
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
// OID 2.5.29.17 (subjectAltName)
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
// OID 1.3.6.1.5.5.7.3.1 (serverAuth) & .2 (clientAuth)
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

fn ed25519_alg_id() -> Vec<u8> {
    der_seq(&[der_oid(OID_ED25519)])
}

fn der_name(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid(OID_CN), der_utf8_string(cn)]);
    der_seq(&[der_set(&[atv])])
}

/// Format unix timestamp seconds as GeneralizedTime `YYYYMMDDHHMMSSZ` (RFC 5280 compliant).
fn unix_to_generalized_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let s = format!("{year:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
    der_tlv(0x18, s.as_bytes())
}

fn encode_pkcs8_ed25519(sk: &SigningKey) -> Vec<u8> {
    let inner_seed = der_octet_string(&sk.to_bytes());
    der_seq(&[
        der_int_u64(0),
        ed25519_alg_id(),
        der_octet_string(&inner_seed),
    ])
}

fn build_x509_v3(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pk: &[u8; 32],
    issuer_sk: &SigningKey,
    is_ca: bool,
    not_before_secs: u64,
    not_after_secs: u64,
) -> Vec<u8> {
    let version = der_explicit(0, &der_int_u64(2)); // v3
    let validity = der_seq(&[
        unix_to_generalized_time(not_before_secs),
        unix_to_generalized_time(not_after_secs),
    ]);
    let spki = der_seq(&[ed25519_alg_id(), der_bit_string(subject_pk)]);

    let mut exts = Vec::new();
    // BasicConstraints (critical = TRUE)
    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_seq(&[
        der_oid(OID_BASIC_CONSTRAINTS),
        der_tlv(0x01, &[0xff]),
        der_octet_string(&bc_val),
    ]));

    // KeyUsage (critical = TRUE): CA = keyCertSign(bit 5)|cRLSign(bit 6); leaf = digitalSignature(bit 0)
    let ku_val = if is_ca {
        der_tlv(0x03, &[0x01, 0x06])
    } else {
        der_tlv(0x03, &[0x07, 0x80])
    };
    exts.push(der_seq(&[
        der_oid(OID_KEY_USAGE),
        der_tlv(0x01, &[0xff]),
        der_octet_string(&ku_val),
    ]));

    if !is_ca {
        let eku_val = der_seq(&[der_oid(OID_SERVER_AUTH), der_oid(OID_CLIENT_AUTH)]);
        exts.push(der_seq(&[
            der_oid(OID_EXT_KEY_USAGE),
            der_octet_string(&eku_val),
        ]));
        // SAN: DNS:localhost + IP:127.0.0.1
        let san_val = der_seq(&[
            der_tlv(0x82, b"localhost"),
            der_tlv(0x87, &[127, 0, 0, 1]),
        ]);
        exts.push(der_seq(&[der_oid(OID_SAN), der_octet_string(&san_val)]));
    }

    let ext_block = der_explicit(3, &der_seq(&exts));
    let tbs = der_seq(&[
        version,
        der_int_u64(serial),
        ed25519_alg_id(),
        der_name(issuer_cn),
        validity,
        der_name(subject_cn),
        spki,
        ext_block,
    ]);

    let sig = issuer_sk.sign(&tbs).to_bytes();
    der_seq(&[tbs, ed25519_alg_id(), der_bit_string(&sig)])
}

/// Serializable Org CA bundle (sealed at rest in `secrets/ca.sealed`).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct OrgCaBundle {
    pub cn: String,
    pub ca_sk_seed: [u8; 32],
    pub ca_cert_der: Vec<u8>,
}

/// Organization Root CA able to mint short-lived auto-rotating workload certificates.
#[derive(Clone)]
pub struct OrgCa {
    pub cn: String,
    pub ca_sk: SigningKey,
    pub ca_cert_der: Vec<u8>,
}

impl OrgCa {
    pub fn to_bundle(&self) -> OrgCaBundle {
        OrgCaBundle {
            cn: self.cn.clone(),
            ca_sk_seed: self.ca_sk.to_bytes(),
            ca_cert_der: self.ca_cert_der.clone(),
        }
    }

    pub fn from_bundle(b: &OrgCaBundle) -> Self {
        Self {
            cn: b.cn.clone(),
            ca_sk: SigningKey::from_bytes(&b.ca_sk_seed),
            ca_cert_der: b.ca_cert_der.clone(),
        }
    }

    pub fn generate(cn: &str) -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let ca_sk = SigningKey::from_bytes(&seed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca_cert_der = build_x509_v3(
            1,
            cn,
            cn,
            &ca_sk.verifying_key().to_bytes(),
            &ca_sk,
            true,
            now.saturating_sub(3600),
            now + 10 * 365 * 86_400,
        );
        Self {
            cn: cn.to_string(),
            ca_sk,
            ca_cert_der,
        }
    }

    pub fn issue_workload_cert(
        &self,
        role_cn: &str,
        serial: u64,
        ttl_secs: u64,
    ) -> Result<WorkloadIdentity> {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert_der = build_x509_v3(
            serial,
            &self.cn,
            role_cn,
            &sk.verifying_key().to_bytes(),
            &self.ca_sk,
            false,
            now.saturating_sub(60),
            now + ttl_secs,
        );
        let pkcs8_der = encode_pkcs8_ed25519(&sk);
        let certified_key = make_certified_key(cert_der.clone(), pkcs8_der.clone())?;
        Ok(WorkloadIdentity {
            role_cn: role_cn.to_string(),
            serial,
            cert_der,
            pkcs8_der,
            certified_key,
        })
    }
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct WorkloadIdentity {
    pub role_cn: String,
    pub serial: u64,
    pub cert_der: Vec<u8>,
    pub pkcs8_der: Vec<u8>,
    pub certified_key: Arc<CertifiedKey>,
}

fn make_certified_key(cert_der: Vec<u8>, pkcs8_der: Vec<u8>) -> Result<Arc<CertifiedKey>> {
    let key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)))
        .map_err(|e| anyhow::anyhow!("load ed25519 pkcs8 key: {e:?}"))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert_der)],
        key,
    )))
}

/// Thread-safe hot-reloading certificate resolver for zero-downtime live mTLS rotation!
#[derive(Debug, Clone)]
pub struct RotatingCertResolver {
    current: Arc<RwLock<(u64, Arc<CertifiedKey>)>>,
}

impl RotatingCertResolver {
    pub fn new(id: &WorkloadIdentity) -> Self {
        Self {
            current: Arc::new(RwLock::new((id.serial, id.certified_key.clone()))),
        }
    }

    pub fn rotate(&self, next: &WorkloadIdentity) {
        let mut guard = self.current.write().unwrap();
        *guard = (next.serial, next.certified_key.clone());
    }

    pub fn active_serial(&self) -> u64 {
        self.current.read().unwrap().0
    }
}

impl ResolvesServerCert for RotatingCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().1.clone())
    }
}

impl ResolvesClientCert for RotatingCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().1.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

pub fn root_store_from_ca_der(ca_cert_der: &[u8]) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(ca_cert_der.to_vec()))
        .context("add org CA cert to root store")?;
    Ok(store)
}

#[cfg(test)]
pub fn build_mtls_server_config(
    ca: &OrgCa,
    resolver: Arc<RotatingCertResolver>,
) -> Result<Arc<ServerConfig>> {
    build_mtls_server_config_from_der(&ca.ca_cert_der, resolver)
}

pub fn build_mtls_server_config_from_der(
    ca_cert_der: &[u8],
    resolver: Arc<RotatingCertResolver>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(root_store_from_ca_der(ca_cert_der)?);
    let client_verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .context("build WebPkiClientVerifier")?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(resolver);
    Ok(Arc::new(cfg))
}

#[cfg(test)]
pub fn build_mtls_client_config(
    ca: &OrgCa,
    resolver: Arc<RotatingCertResolver>,
) -> Result<Arc<ClientConfig>> {
    build_mtls_client_config_from_der(&ca.ca_cert_der, resolver)
}

pub fn build_mtls_client_config_from_der(
    ca_cert_der: &[u8],
    resolver: Arc<RotatingCertResolver>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = root_store_from_ca_der(ca_cert_der)?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtls_http::{call_mtls_rpc, serve_one_mtls_rpc};
    use std::net::TcpListener;

    #[test]
    fn mtls_live_rotation_and_rogue_ca_rejection() {
        let ca = OrgCa::generate("sovereign-mesh-test-ca");
        let rogue_ca = OrgCa::generate("rogue-ca");

        let srv_id1 = ca.issue_workload_cert("gateway", 10, 3600).unwrap();
        let cli_id1 = ca.issue_workload_cert("source", 11, 3600).unwrap();
        let rogue_cli = rogue_ca.issue_workload_cert("source", 99, 3600).unwrap();

        let srv_res = Arc::new(RotatingCertResolver::new(&srv_id1));
        let cli_res = Arc::new(RotatingCertResolver::new(&cli_id1));
        let rogue_res = Arc::new(RotatingCertResolver::new(&rogue_cli));

        let srv_cfg = build_mtls_server_config(&ca, srv_res.clone()).unwrap();
        let cli_cfg = build_mtls_client_config(&ca, cli_res.clone()).unwrap();
        let rogue_cfg = build_mtls_client_config(&ca, rogue_res).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let srv_cfg_bg = srv_cfg.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                let _ = serve_one_mtls_rpc(stream, srv_cfg_bg.clone(), |path, body| {
                    assert_eq!(path, "/ping");
                    Ok(body.to_vec())
                });
            }
        });

        // 1. Authorized client succeeds
        let r1 = call_mtls_rpc(&addr, cli_cfg.clone(), "/ping", b"hello1").unwrap();
        assert_eq!(r1, b"hello1");

        // 2. Rogue CA client MUST be rejected by mTLS server
        let rogue_err = call_mtls_rpc(&addr, rogue_cfg, "/ping", b"evil");
        assert!(rogue_err.is_err(), "rogue CA client must fail mTLS handshake");

        // 3. Hot-rotate BOTH server and client certs without restarting listener
        let srv_id2 = ca.issue_workload_cert("gateway", 20, 3600).unwrap();
        let cli_id2 = ca.issue_workload_cert("source", 21, 3600).unwrap();
        srv_res.rotate(&srv_id2);
        cli_res.rotate(&cli_id2);
        assert_eq!(srv_res.active_serial(), 20);
        assert_eq!(cli_res.active_serial(), 21);

        let r2 = call_mtls_rpc(&addr, cli_cfg, "/ping", b"hello2").unwrap();
        assert_eq!(r2, b"hello2");

        handle.join().unwrap();
    }
}
