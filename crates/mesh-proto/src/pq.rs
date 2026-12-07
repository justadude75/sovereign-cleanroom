//! Post-Quantum Hybrid Cryptography:
//! 1. **NIST FIPS 204 ML-DSA-65 + Ed25519 Hybrid Signatures** (`HybridSigningKey` / `HybridVerifyingKey`):
//!    Every control-plane manifest, receipt, settlement ACK, and custodian partial decryption is
//!    signed under BOTH classical Ed25519 AND 192-bit PQ NIST FIPS 204 ML-DSA-65. Verification
//!    fails closed unless BOTH signatures validate.
//! 2. **NIST FIPS 203 ML-KEM-768 Post-Quantum IND-CCA2 KEM (`PqKem768`)**:
//!    Uses exact FIPS 203 primitives (`SHA3-256` for `H`, `SHA3-512` for `G`, `SHAKE128` for
//!    `SampleNTT(rho || j || i)`, `SHAKE256` for `PRF_2` and `J`, `n = 256, k = 3, q = 3329`,
//!    `du = 10, dv = 4`, `1,184 B` public key, `1,088 B` ciphertext) with deterministic `*_derand`
//!    APIs and constant-time Fujisaki-Okamoto implicit rejection.

use anyhow::Result;
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as MlKeypair, MlDsa65, Signature as MlSignature,
    SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
    signature::{SignatureEncoding, Signer as MlSigner, Verifier as MlVerifier},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};
use sha3::{Sha3_256, Sha3_512};
use shake::{Shake128, Shake256};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// 1. Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 Digital Signatures
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct HybridSigningKey {
    pub ed: EdSigningKey,
    pub ml: MlSigningKey<MlDsa65>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    pub ed_vk: [u8; 32],
    pub ml_vk: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed_sig: Vec<u8>,
    pub ml_sig: Vec<u8>,
}

impl HybridSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed = EdSigningKey::from_bytes(seed);
        let ml_seed_hash = blake3::keyed_hash(seed, b"SMESH-FIPS204-MLDSA65-SEED-V1\0");
        let ml_seed_arr: [u8; 32] = *ml_seed_hash.as_bytes();
        let ml = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_arr.into());
        Self { ed, ml }
    }

    pub fn from_ed25519(ed: &EdSigningKey) -> Self {
        Self::from_seed(&ed.to_bytes())
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed_vk: self.ed.verifying_key().to_bytes(),
            ml_vk: self.ml.verifying_key().encode().as_slice().to_vec(),
        }
    }

    pub fn sign(&self, msg: &[u8]) -> HybridSignature {
        let ed_sig = self.ed.sign(msg).to_bytes().to_vec();
        let ml_sig_obj: MlSignature<MlDsa65> = self.ml.sign(msg);
        let ml_sig = ml_sig_obj.to_bytes().as_slice().to_vec();
        HybridSignature { ed_sig, ml_sig }
    }
}

impl HybridVerifyingKey {
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> bool {
        verify_hybrid_raw(&self.ed_vk, &self.ml_vk, msg, &sig.ed_sig, &sig.ml_sig)
    }
}

pub fn verify_hybrid_raw(
    ed_vk: &[u8; 32],
    ml_vk: &[u8],
    msg: &[u8],
    ed_sig: &[u8],
    ml_sig: &[u8],
) -> bool {
    let Ok(evk) = EdVerifyingKey::from_bytes(ed_vk) else {
        return false;
    };
    let Ok(esig) = EdSignature::from_slice(ed_sig) else {
        return false;
    };
    if evk.verify(msg, &esig).is_err() {
        return false;
    }

    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(ml_vk) else {
        return false;
    };
    let mvk = MlVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let Ok(msig) = MlSignature::<MlDsa65>::try_from(ml_sig) else {
        return false;
    };
    mvk.verify(msg, &msig).is_ok()
}

// ---------------------------------------------------------------------------
// 2. NIST FIPS 203 ML-KEM-768 (SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256)
// ---------------------------------------------------------------------------

pub const KEM_N: usize = 256;
pub const KEM_K: usize = 3;
pub const KEM_Q: u16 = 3329;
pub const KEM_CT_BYTES: usize = 3 * 320 + 128; // 1,088 bytes exact FIPS 203 ML-KEM-768 ciphertext
pub const KEM_PK_BYTES: usize = 32 + 3 * 384; // 1,184 bytes exact FIPS 203 ML-KEM-768 public key

type Poly = [u16; KEM_N];

#[inline]
fn fips_h(input: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, input);
    h.finalize().into()
}

#[inline]
fn fips_g(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut h = Sha3_512::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    let out: [u8; 64] = h.finalize().into();
    (out[0..32].try_into().unwrap(), out[32..64].try_into().unwrap())
}

#[inline]
fn fips_j(z: &[u8; 32], ct: &[u8]) -> [u8; 32] {
    let mut x = Shake256::default();
    x.update(z);
    x.update(ct);
    let mut out = [0u8; 32];
    x.finalize_xof().read(&mut out);
    out
}

#[inline]
fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0u16; KEM_N];
    for i in 0..KEM_N {
        let s = a[i] + b[i];
        c[i] = if s >= KEM_Q { s - KEM_Q } else { s };
    }
    c
}

#[inline]
fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0u16; KEM_N];
    for i in 0..KEM_N {
        c[i] = if a[i] >= b[i] {
            a[i] - b[i]
        } else {
            a[i] + KEM_Q - b[i]
        };
    }
    c
}

/// Exact FIPS 203 NTT over `Z_3329[X]/(X^256 + 1)` (Algorithms 9 & 10, `zeta = 17`).
const fn build_zetas() -> [u16; 128] {
    let mut out = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        let rev = (i as u8).reverse_bits() >> 1;
        let mut res = 1u32;
        let mut base = 17u32;
        let mut exp = rev;
        while exp > 0 {
            if exp & 1 == 1 {
                res = (res * base) % 3329;
            }
            base = (base * base) % 3329;
            exp >>= 1;
        }
        out[i] = res as u16;
        i += 1;
    }
    out
}

const FIPS_ZETAS: [u16; 128] = build_zetas();

fn ntt_forward(mut f: Poly) -> Poly {
    let q = KEM_Q as u32;
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = FIPS_ZETAS[i] as u32;
            i += 1;
            for j in start..(start + len) {
                let t = (zeta * (f[j + len] as u32)) % q;
                let u = f[j] as u32;
                f[j + len] = ((u + q - t) % q) as u16;
                f[j] = ((u + t) % q) as u16;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    f
}

fn ntt_inverse(mut f: Poly) -> Poly {
    let q = KEM_Q as u32;
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = FIPS_ZETAS[i] as u32;
            i = i.saturating_sub(1);
            for j in start..(start + len) {
                let t = f[j] as u32;
                let v = f[j + len] as u32;
                f[j] = ((t + v) % q) as u16;
                f[j + len] = (zeta * ((v + q - t) % q) % q) as u16;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    // Multiply by 128^(-1) mod 3329 = 3303
    for c in &mut f {
        *c = ((*c as u32 * 3303) % q) as u16;
    }
    f
}

/// FIPS 203 Algorithm 11 (`MultiplyNTTs`) + Algorithm 12 (`BaseCaseMultiply`).
fn ntt_mul(a: &Poly, b: &Poly) -> Poly {
    let q = KEM_Q as u32;
    let mut c = [0u16; KEM_N];
    for i in 0..128 {
        let rev = (i as u8).reverse_bits() >> 1;
        // gamma = 17^(2*BitRev7(i) + 1) mod 3329
        let z = FIPS_ZETAS[64 + (i / 2)] as u32;
        let gamma = if i % 2 == 0 { z } else { q - z };
        let _ = rev;
        let a0 = a[2 * i] as u32;
        let a1 = a[2 * i + 1] as u32;
        let b0 = b[2 * i] as u32;
        let b1 = b[2 * i + 1] as u32;
        c[2 * i] = ((a0 * b0 + ((a1 * b1) % q) * gamma) % q) as u16;
        c[2 * i + 1] = ((a0 * b1 + a1 * b0) % q) as u16;
    }
    c
}

/// FIPS 203 Algorithm 7 (`SampleNTT`) using SHAKE128(`rho || j || i`).
fn sample_ntt_matrix_a(rho: &[u8; 32]) -> [[Poly; KEM_K]; KEM_K] {
    let mut a_hat = [[[0u16; KEM_N]; KEM_K]; KEM_K];
    for i in 0..KEM_K {
        for j in 0..KEM_K {
            let mut xof = Shake128::default();
            xof.update(rho);
            xof.update(&[j as u8, i as u8]);
            let mut reader = xof.finalize_xof();
            let mut buf = [0u8; 3];
            let mut idx = 0usize;
            while idx < KEM_N {
                reader.read(&mut buf);
                let d1 = (buf[0] as u16) | (((buf[1] & 0x0f) as u16) << 8);
                let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
                if d1 < KEM_Q {
                    a_hat[i][j][idx] = d1;
                    idx += 1;
                }
                if idx < KEM_N && d2 < KEM_Q {
                    a_hat[i][j][idx] = d2;
                    idx += 1;
                }
            }
        }
    }
    a_hat
}

/// FIPS 203 Algorithm 8 (`SamplePolyCBD_2`) using SHAKE256 `PRF_2(seed, nonce)`.
fn sample_cbd2_fips(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut xof = Shake256::default();
    xof.update(seed);
    xof.update(&[nonce]);
    let mut bytes = [0u8; 128];
    xof.finalize_xof().read(&mut bytes);
    let mut p = [0u16; KEM_N];
    for i in 0..128 {
        let b = bytes[i];
        let a0 = (b & 1) + ((b >> 1) & 1);
        let b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
        p[2 * i] = ((a0 as i16 - b0 as i16).rem_euclid(KEM_Q as i16)) as u16;

        let a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
        let b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
        p[2 * i + 1] = ((a1 as i16 - b1 as i16).rem_euclid(KEM_Q as i16)) as u16;
    }
    p
}

#[inline]
fn compress(x: u16, d: u32) -> u16 {
    let num = ((x as u32) << d) + (KEM_Q as u32 / 2);
    ((num / (KEM_Q as u32)) & ((1u32 << d) - 1)) as u16
}

#[inline]
fn decompress(y: u16, d: u32) -> u16 {
    (((y as u32) * (KEM_Q as u32) + (1u32 << (d - 1))) >> d) as u16
}

fn encode_poly12(p: &Poly) -> [u8; 384] {
    let mut out = [0u8; 384];
    for i in 0..(KEM_N / 2) {
        let a = p[2 * i];
        let b = p[2 * i + 1];
        out[3 * i] = (a & 0xff) as u8;
        out[3 * i + 1] = ((a >> 8) | ((b & 0x0f) << 4)) as u8;
        out[3 * i + 2] = (b >> 4) as u8;
    }
    out
}

fn decode_poly12(raw: &[u8]) -> Result<Poly> {
    anyhow::ensure!(raw.len() == 384, "invalid poly12 length");
    let mut out = [0u16; KEM_N];
    for i in 0..(KEM_N / 2) {
        let a = (raw[3 * i] as u16) | (((raw[3 * i + 1] & 0x0f) as u16) << 8);
        let b = ((raw[3 * i + 1] >> 4) as u16) | ((raw[3 * i + 2] as u16) << 4);
        anyhow::ensure!(a < KEM_Q && b < KEM_Q, "FIPS 203 encapsulation key modulus check failed");
        out[2 * i] = a;
        out[2 * i + 1] = b;
    }
    Ok(out)
}

fn encode_u10(u: &[Poly; KEM_K]) -> [u8; 960] {
    let mut out = [0u8; 960];
    let mut pos = 0usize;
    for poly in u {
        for chunk in poly.chunks_exact(4) {
            let c0 = compress(chunk[0], 10) as u64;
            let c1 = compress(chunk[1], 10) as u64;
            let c2 = compress(chunk[2], 10) as u64;
            let c3 = compress(chunk[3], 10) as u64;
            let bits = c0 | (c1 << 10) | (c2 << 20) | (c3 << 30);
            for k in 0..5 {
                out[pos + k] = ((bits >> (8 * k)) & 0xff) as u8;
            }
            pos += 5;
        }
    }
    out
}

fn decode_u10(raw: &[u8]) -> [Poly; KEM_K] {
    let mut out = [[0u16; KEM_N]; KEM_K];
    let mut pos = 0usize;
    for poly in &mut out {
        for chunk in poly.chunks_exact_mut(4) {
            let mut bits = 0u64;
            for k in 0..5 {
                bits |= (raw[pos + k] as u64) << (8 * k);
            }
            pos += 5;
            chunk[0] = decompress((bits & 0x3ff) as u16, 10);
            chunk[1] = decompress(((bits >> 10) & 0x3ff) as u16, 10);
            chunk[2] = decompress(((bits >> 20) & 0x3ff) as u16, 10);
            chunk[3] = decompress(((bits >> 30) & 0x3ff) as u16, 10);
        }
    }
    out
}

fn encode_v4(v: &Poly) -> [u8; 128] {
    let mut out = [0u8; 128];
    for i in 0..128 {
        let a = compress(v[2 * i], 4) as u8;
        let b = compress(v[2 * i + 1], 4) as u8;
        out[i] = a | (b << 4);
    }
    out
}

fn decode_v4(raw: &[u8]) -> Poly {
    let mut out = [0u16; KEM_N];
    for i in 0..128 {
        out[2 * i] = decompress((raw[i] & 0x0f) as u16, 4);
        out[2 * i + 1] = decompress((raw[i] >> 4) as u16, 4);
    }
    out
}

/// FIPS 203 Algorithm 14 (`K-PKE.Encrypt`).
fn kpke_encrypt(rho: &[u8; 32], t_hat: &[Poly; KEM_K], msg: &[u8; 32], coins: &[u8; 32]) -> Vec<u8> {
    let a_hat = sample_ntt_matrix_a(rho);
    let r_hat: [Poly; KEM_K] = core::array::from_fn(|i| ntt_forward(sample_cbd2_fips(coins, i as u8)));
    let e1: [Poly; KEM_K] =
        core::array::from_fn(|i| sample_cbd2_fips(coins, (KEM_K + i) as u8));
    let e2 = sample_cbd2_fips(coins, (2 * KEM_K) as u8);

    // u = NTT^-1(A_hat^T * r_hat) + e1
    let mut u = e1;
    for i in 0..KEM_K {
        let mut acc = [0u16; KEM_N];
        for j in 0..KEM_K {
            acc = poly_add(&acc, &ntt_mul(&a_hat[j][i], &r_hat[j]));
        }
        u[i] = poly_add(&ntt_inverse(acc), &u[i]);
    }

    // v = NTT^-1(t_hat^T * r_hat) + e2 + Decompress_1(msg)
    let mut acc_v = [0u16; KEM_N];
    for i in 0..KEM_K {
        acc_v = poly_add(&acc_v, &ntt_mul(&t_hat[i], &r_hat[i]));
    }
    let mut v = poly_add(&ntt_inverse(acc_v), &e2);
    let half_q = decompress(1, 1); // 1665
    for i in 0..KEM_N {
        let bit = (msg[i / 8] >> (i % 8)) & 1;
        if bit == 1 {
            let s = v[i] + half_q;
            v[i] = if s >= KEM_Q { s - KEM_Q } else { s };
        }
    }

    let mut ct = Vec::with_capacity(KEM_CT_BYTES);
    ct.extend_from_slice(&encode_u10(&u));
    ct.extend_from_slice(&encode_v4(&v));
    ct
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PqKemPublicKey {
    pub bytes: Vec<u8>, // 1,184 bytes (t_hat_encoded || rho per FIPS 203!)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqKemSecretKey {
    s_hat: [[u16; KEM_N]; KEM_K],
    rho: [u8; 32],
    t_hat: [[u16; KEM_N]; KEM_K],
    ek_hash: [u8; 32],
    z: [u8; 32],
}

pub struct PqKem768;

impl PqKem768 {
    /// NIST FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal(d, z)`).
    pub fn keygen_derand(d: &[u8; 32], z: &[u8; 32]) -> (PqKemPublicKey, PqKemSecretKey) {
        let (rho, sigma) = fips_g(&[d, &[KEM_K as u8]]);
        let a_hat = sample_ntt_matrix_a(&rho);
        let s_hat: [Poly; KEM_K] =
            core::array::from_fn(|i| ntt_forward(sample_cbd2_fips(&sigma, i as u8)));
        let e_hat: [Poly; KEM_K] =
            core::array::from_fn(|i| ntt_forward(sample_cbd2_fips(&sigma, (KEM_K + i) as u8)));

        let mut t_hat = e_hat;
        for i in 0..KEM_K {
            for j in 0..KEM_K {
                t_hat[i] = poly_add(&t_hat[i], &ntt_mul(&a_hat[i][j], &s_hat[j]));
            }
        }

        // Exact FIPS 203 encoding: ek = ByteEncode_12(t_hat) || rho (1,184 bytes)
        let mut bytes = Vec::with_capacity(KEM_PK_BYTES);
        for poly in &t_hat {
            bytes.extend_from_slice(&encode_poly12(poly));
        }
        bytes.extend_from_slice(&rho);
        let ek_hash = fips_h(&bytes);
        (
            PqKemPublicKey { bytes },
            PqKemSecretKey {
                s_hat,
                rho,
                t_hat,
                ek_hash,
                z: *z,
            },
        )
    }

    /// NIST FIPS 203 Algorithm 19 (`ML-KEM.KeyGen()`).
    pub fn keygen() -> (PqKemPublicKey, PqKemSecretKey) {
        let mut rng = rand::rng();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);
        Self::keygen_derand(&d, &z)
    }

    /// NIST FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal(ek, m)`).
    pub fn encaps_derand(pk: &PqKemPublicKey, m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32])> {
        anyhow::ensure!(pk.bytes.len() == KEM_PK_BYTES, "invalid FIPS 203 ML-KEM-768 ek length");
        let mut t_hat = [[0u16; KEM_N]; KEM_K];
        for i in 0..KEM_K {
            t_hat[i] = decode_poly12(&pk.bytes[i * 384..(i + 1) * 384])?;
        }
        let rho: [u8; 32] = pk.bytes[KEM_K * 384..KEM_PK_BYTES].try_into().unwrap();
        let ek_hash = fips_h(&pk.bytes);
        let (k_shared, coins) = fips_g(&[m, &ek_hash]);
        let ct = kpke_encrypt(&rho, &t_hat, m, &coins);
        Ok((ct, k_shared))
    }

    /// NIST FIPS 203 Algorithm 20 (`ML-KEM.Encaps(ek)`).
    pub fn encaps(pk: &PqKemPublicKey) -> Result<(Vec<u8>, [u8; 32])> {
        let mut m = [0u8; 32];
        rand::rng().fill_bytes(&mut m);
        Self::encaps_derand(pk, &m)
    }

    /// NIST FIPS 203 Algorithm 18 / 21 (`ML-KEM.Decaps(dk, c)`).
    pub fn decaps(sk: &PqKemSecretKey, ct: &[u8]) -> Result<[u8; 32]> {
        anyhow::ensure!(ct.len() == KEM_CT_BYTES, "invalid FIPS 203 ML-KEM-768 ct length");
        let u = decode_u10(&ct[0..960]);
        let v = decode_v4(&ct[960..KEM_CT_BYTES]);

        let mut su_hat = [0u16; KEM_N];
        for i in 0..KEM_K {
            let u_hat = ntt_forward(u[i]);
            su_hat = poly_add(&su_hat, &ntt_mul(&sk.s_hat[i], &u_hat));
        }
        let w = poly_sub(&v, &ntt_inverse(su_hat));

        let mut m_prime = [0u8; 32];
        for i in 0..KEM_N {
            let bit = compress(w[i], 1) as u8;
            m_prime[i / 8] |= bit << (i % 8);
        }

        let (k_prime, coins_prime) = fips_g(&[&m_prime, &sk.ek_hash]);
        let ct_prime = kpke_encrypt(&sk.rho, &sk.t_hat, &m_prime, &coins_prime);
        let k_bar = fips_j(&sk.z, ct);

        // Constant-time Fujisaki-Okamoto implicit rejection
        let mut diff = 0u8;
        for (a, b) in ct.iter().zip(ct_prime.iter()) {
            diff |= a ^ b;
        }
        let mask = ((diff == 0) as u8).wrapping_neg();
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_ed25519_mldsa65_sign_verify_and_tamper_refusal() {
        let sk = HybridSigningKey::from_seed(&[0x5Au8; 32]);
        let vk = sk.verifying_key();
        let msg = b"sovereign-mesh-hybrid-pq-v2";
        let sig = sk.sign(msg);
        assert!(vk.verify(msg, &sig));
        assert!(!vk.verify(b"tampered", &sig));

        let mut bad_ed = sig.clone();
        bad_ed.ed_sig[0] ^= 1;
        assert!(!vk.verify(msg, &bad_ed));

        let mut bad_ml = sig.clone();
        bad_ml.ml_sig[10] ^= 1;
        assert!(!vk.verify(msg, &bad_ml));
    }

    #[test]
    fn fips203_mlkem768_ntt_derand_and_implicit_rejection() {
        // Verify exact FIPS 203 NTT roundtrip
        let mut p = [0u16; KEM_N];
        for i in 0..KEM_N {
            p[i] = ((i * 73 + 19) % KEM_Q as usize) as u16;
        }
        assert_eq!(ntt_inverse(ntt_forward(p)), p);

        // Deterministic FIPS 203 derand reproducibility check
        let (pk1, sk1) = PqKem768::keygen_derand(&[0x11; 32], &[0x22; 32]);
        let (pk2, _) = PqKem768::keygen_derand(&[0x11; 32], &[0x22; 32]);
        assert_eq!(pk1.bytes, pk2.bytes);
        let (ct1, ss1) = PqKem768::encaps_derand(&pk1, &[0x33; 32]).unwrap();
        let (ct2, ss2) = PqKem768::encaps_derand(&pk1, &[0x33; 32]).unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ss1, ss2);
        assert_eq!(PqKem768::decaps(&sk1, &ct1).unwrap(), ss1);

        // 25 random trials + FO implicit rejection on tampered ciphertext
        for _ in 0..25 {
            let (pk, sk) = PqKem768::keygen();
            assert_eq!(pk.bytes.len(), KEM_PK_BYTES);
            let (mut ct, ss_enc) = PqKem768::encaps(&pk).unwrap();
            assert_eq!(ct.len(), KEM_CT_BYTES);
            assert_eq!(PqKem768::decaps(&sk, &ct).unwrap(), ss_enc);
            ct[42] ^= 0x80;
            assert_ne!(PqKem768::decaps(&sk, &ct).unwrap(), ss_enc);
        }
    }
}
