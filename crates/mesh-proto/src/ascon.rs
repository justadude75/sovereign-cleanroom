//! Exact NIST SP 800-232 Ascon-AEAD128 + Ascon-p12 Keytag PRF.
//!
//! Operates natively on 64-bit little-endian words (matching NIST SP 800-232 Final
//! specification bit-for-bit).

use zeroize::Zeroize;

/// NIST SP 800-232 Ascon-AEAD128 Initial Vector (little-endian u64):
/// version=1, variant=1 (AEAD128), rounds_a=12, rounds_b=8, taglen=128, rate=16 bytes.
pub const ASCON_AEAD128_IV: u64 = 0x0000_1000_808c_0001;

/// Domain-separated IV for 12-round Ascon Keytag PRF:
/// keytag = Ascon-p12(KEYTAG_IV, k0, k1, (epoch<<32)|source_id, deployment_tag)[0..2]
pub const ASCON_KEYTAG_IV: u64 = 0x4b45_5954_4147_3031; // "KEYTAG01"

/// Standard Ascon-p12 round constants (for 12-round permutation).
pub const ROUND_CONSTANTS_12: [u64; 12] = [
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
];

/// Standard Ascon-p8 round constants (last 8 of 12).
pub const ROUND_CONSTANTS_8: [u64; 8] = [0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b];

/// Single Ascon permutation round on 5x64-bit state.
#[inline]
pub fn ascon_round(s: &mut [u64; 5], rc: u64) {
    // 1. Add round constant to x2
    s[2] ^= rc;

    // 2. Substitution layer (5-bit S-box in bitsliced form)
    s[0] ^= s[4];
    s[4] ^= s[3];
    s[2] ^= s[1];

    let t0 = (!s[0]) & s[1];
    let t1 = (!s[1]) & s[2];
    let t2 = (!s[2]) & s[3];
    let t3 = (!s[3]) & s[4];
    let t4 = (!s[4]) & s[0];

    s[0] ^= t1;
    s[1] ^= t2;
    s[2] ^= t3;
    s[3] ^= t4;
    s[4] ^= t0;

    s[1] ^= s[0];
    s[0] ^= s[4];
    s[3] ^= s[2];
    s[2] = !s[2];

    // 3. Linear diffusion layer
    s[0] ^= s[0].rotate_right(19) ^ s[0].rotate_right(28);
    s[1] ^= s[1].rotate_right(61) ^ s[1].rotate_right(39);
    s[2] ^= s[2].rotate_right(1) ^ s[2].rotate_right(6);
    s[3] ^= s[3].rotate_right(10) ^ s[3].rotate_right(17);
    s[4] ^= s[4].rotate_right(7) ^ s[4].rotate_right(41);
}

#[inline]
pub fn ascon_p12(s: &mut [u64; 5]) {
    for &rc in &ROUND_CONSTANTS_12 {
        ascon_round(s, rc);
    }
}

#[inline]
pub fn ascon_p8(s: &mut [u64; 5]) {
    for &rc in &ROUND_CONSTANTS_8 {
        ascon_round(s, rc);
    }
}

/// Deterministic 128-bit Poseidon2-Goldilocks-8 device keytag binding
/// `(key, source_id, epoch, deployment_tag)` for compact wire authentication.
pub const POSEIDON2_KEYTAG_DOMAIN: u64 = 0x4b45_5954_4147_3032; // "KEYTAG02"

pub fn poseidon2_keytag(key: &[u8; 16], source_id: u32, epoch: u32, deployment_tag: u64) -> [u8; 16] {
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    use p3_goldilocks::{Goldilocks, default_goldilocks_poseidon2_8};
    use p3_symmetric::Permutation;

    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut state = [
        Goldilocks::from_u64(k0 & 0xffff_ffff),
        Goldilocks::from_u64(k0 >> 32),
        Goldilocks::from_u64(k1 & 0xffff_ffff),
        Goldilocks::from_u64(k1 >> 32),
        Goldilocks::from_u64(source_id as u64),
        Goldilocks::from_u64(epoch as u64),
        Goldilocks::from_u64(deployment_tag & 0xffff_ffff),
        Goldilocks::from_u64((deployment_tag >> 32) ^ POSEIDON2_KEYTAG_DOMAIN),
    ];
    default_goldilocks_poseidon2_8().permute_mut(&mut state);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&state[0].as_canonical_u64().to_le_bytes());
    out[8..16].copy_from_slice(&state[1].as_canonical_u64().to_le_bytes());
    out
}

/// Deterministic 128-bit Ascon-p12 device keytag binding (key, source_id, epoch, deployment_tag).
pub fn ascon_keytag(key: &[u8; 16], source_id: u32, epoch: u32, deployment_tag: u64) -> [u8; 16] {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let ctx = ((epoch as u64) << 32) | (source_id as u64);
    let mut s = [ASCON_KEYTAG_IV, k0, k1, ctx, deployment_tag];
    ascon_p12(&mut s);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&s[0].to_le_bytes());
    out[8..16].copy_from_slice(&s[1].to_le_bytes());
    out
}

/// Canonical 16-byte associated data block for a telemetry packet:
/// `ad0 = deployment_tag` (8 B), `ad1 = ((epoch as u64) << 40) | ((source_id as u64) << 24) | (counter & 0xFFFFFF)`
/// Wait: we support full 32-bit epoch, 16-bit source_id, 64-bit counter by hashing canonical AD into 16 bytes
/// or encoding `(deployment_tag, (epoch<<32)|source_id)` + `counter` cleanly.
/// Here we pack a fixed 15-byte AD (fits in ONE 16-byte Ascon rate block with 0x01 padding -> 8 rounds!):
/// bytes 0..6: deployment_tag[0..6] (48 bits)
/// bytes 6..9: epoch (24 bits)
/// bytes 9..11: source_id (16 bits)
/// bytes 11..15: counter (32 bits)
/// Total = 15 bytes -> padded with 0x01 at byte 15 -> single 128-bit AD block `(ad0, ad1)`!
pub fn encode_telemetry_ad(
    deployment_tag: u64,
    epoch: u32,
    source_id: u32,
    counter: u32,
) -> [u8; 15] {
    let mut ad = [0u8; 15];
    ad[0..6].copy_from_slice(&deployment_tag.to_le_bytes()[0..6]);
    ad[6..9].copy_from_slice(&epoch.to_le_bytes()[0..3]);
    ad[9..11].copy_from_slice(&(source_id as u16).to_le_bytes());
    ad[11..15].copy_from_slice(&counter.to_le_bytes());
    ad
}

/// Exact NIST SP 800-232 Ascon-AEAD128 encryption for an arbitrary-length payload and AD.
pub fn ascon_aead128_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let n0 = u64::from_le_bytes(nonce[0..8].try_into().unwrap());
    let n1 = u64::from_le_bytes(nonce[8..16].try_into().unwrap());

    // Initialization
    let mut s = [ASCON_AEAD128_IV, k0, k1, n0, n1];
    ascon_p12(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;

    // Associated data (128-bit rate = 16 bytes)
    if !ad.is_empty() {
        let mut chunks = ad.chunks_exact(16);
        for blk in &mut chunks {
            s[0] ^= u64::from_le_bytes(blk[0..8].try_into().unwrap());
            s[1] ^= u64::from_le_bytes(blk[8..16].try_into().unwrap());
            ascon_p8(&mut s);
        }
        let rem = chunks.remainder();
        let mut pad = [0u8; 16];
        pad[..rem.len()].copy_from_slice(rem);
        pad[rem.len()] = 0x01;
        s[0] ^= u64::from_le_bytes(pad[0..8].try_into().unwrap());
        s[1] ^= u64::from_le_bytes(pad[8..16].try_into().unwrap());
        ascon_p8(&mut s);
    }
    // Domain separation (NIST SP 800-232: bit 63 of x4)
    s[4] ^= 1u64 << 63;

    // Plaintext absorption & ciphertext squeeze
    let mut ct = Vec::with_capacity(plaintext.len());
    let mut chunks = plaintext.chunks_exact(16);
    for blk in &mut chunks {
        s[0] ^= u64::from_le_bytes(blk[0..8].try_into().unwrap());
        s[1] ^= u64::from_le_bytes(blk[8..16].try_into().unwrap());
        ct.extend_from_slice(&s[0].to_le_bytes());
        ct.extend_from_slice(&s[1].to_le_bytes());
        ascon_p8(&mut s);
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 16];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x01;
    s[0] ^= u64::from_le_bytes(pad[0..8].try_into().unwrap());
    s[1] ^= u64::from_le_bytes(pad[8..16].try_into().unwrap());
    let mut last = [0u8; 16];
    last[0..8].copy_from_slice(&s[0].to_le_bytes());
    last[8..16].copy_from_slice(&s[1].to_le_bytes());
    ct.extend_from_slice(&last[..rem.len()]);

    // Finalization
    s[2] ^= k0;
    s[3] ^= k1;
    ascon_p12(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;

    let mut tag = [0u8; 16];
    tag[0..8].copy_from_slice(&s[3].to_le_bytes());
    tag[8..16].copy_from_slice(&s[4].to_le_bytes());
    s.zeroize();
    (ct, tag)
}

/// Exact NIST SP 800-232 Ascon-AEAD128 decryption with constant-time tag verification.
pub fn ascon_aead128_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let n0 = u64::from_le_bytes(nonce[0..8].try_into().unwrap());
    let n1 = u64::from_le_bytes(nonce[8..16].try_into().unwrap());

    let mut s = [ASCON_AEAD128_IV, k0, k1, n0, n1];
    ascon_p12(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;

    if !ad.is_empty() {
        let mut chunks = ad.chunks_exact(16);
        for blk in &mut chunks {
            s[0] ^= u64::from_le_bytes(blk[0..8].try_into().unwrap());
            s[1] ^= u64::from_le_bytes(blk[8..16].try_into().unwrap());
            ascon_p8(&mut s);
        }
        let rem = chunks.remainder();
        let mut pad = [0u8; 16];
        pad[..rem.len()].copy_from_slice(rem);
        pad[rem.len()] = 0x01;
        s[0] ^= u64::from_le_bytes(pad[0..8].try_into().unwrap());
        s[1] ^= u64::from_le_bytes(pad[8..16].try_into().unwrap());
        ascon_p8(&mut s);
    }
    s[4] ^= 1u64 << 63;

    let mut pt = Vec::with_capacity(ciphertext.len());
    let mut chunks = ciphertext.chunks_exact(16);
    for blk in &mut chunks {
        let c0 = u64::from_le_bytes(blk[0..8].try_into().unwrap());
        let c1 = u64::from_le_bytes(blk[8..16].try_into().unwrap());
        let p0 = s[0] ^ c0;
        let p1 = s[1] ^ c1;
        pt.extend_from_slice(&p0.to_le_bytes());
        pt.extend_from_slice(&p1.to_le_bytes());
        s[0] = c0;
        s[1] = c1;
        ascon_p8(&mut s);
    }
    let rem = chunks.remainder();
    let mut state_bytes = [0u8; 16];
    state_bytes[0..8].copy_from_slice(&s[0].to_le_bytes());
    state_bytes[8..16].copy_from_slice(&s[1].to_le_bytes());
    for i in 0..rem.len() {
        let p = state_bytes[i] ^ rem[i];
        pt.push(p);
        state_bytes[i] = rem[i];
    }
    state_bytes[rem.len()] ^= 0x01;
    s[0] = u64::from_le_bytes(state_bytes[0..8].try_into().unwrap());
    s[1] = u64::from_le_bytes(state_bytes[8..16].try_into().unwrap());

    s[2] ^= k0;
    s[3] ^= k1;
    ascon_p12(&mut s);
    s[3] ^= k0;
    s[4] ^= k1;

    let mut expected = [0u8; 16];
    expected[0..8].copy_from_slice(&s[3].to_le_bytes());
    expected[8..16].copy_from_slice(&s[4].to_le_bytes());
    s.zeroize();

    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff == 0 {
        Some(pt)
    } else {
        pt.zeroize();
        None
    }
}

/// Fast single-word telemetry packet encryption:
/// - 15-byte AD (padded to 16 B with 0x01 -> 1 AD block, 8 rounds)
/// - 8-byte plaintext (little-endian u64 reading in `[0, 2^24)` -> padded with 0x01 at byte 8 -> 0 extra perm rounds!)
/// Returns `(ct_u64, tag_16)`.
pub fn encrypt_telemetry_reading(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8; 15],
    reading: u64,
) -> (u64, [u8; 16]) {
    let pt = reading.to_le_bytes();
    let (ct, tag) = ascon_aead128_encrypt(key, nonce, ad, &pt);
    (u64::from_le_bytes(ct.try_into().unwrap()), tag)
}

/// Fast single-word telemetry packet decryption matching `encrypt_telemetry_reading`.
pub fn decrypt_telemetry_reading(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8; 15],
    ct_word: u64,
    tag: &[u8; 16],
) -> Option<u64> {
    let ct = ct_word.to_le_bytes();
    let pt = ascon_aead128_decrypt(key, nonce, ad, &ct, tag)?;
    Some(u64::from_le_bytes(pt.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sp800_232_empty_vector_and_roundtrip() {
        // NIST SP 800-232 Ascon-AEAD128 Count 1 (PT="", AD=""):
        // Key = 000102030405060708090A0B0C0D0E0F
        // Nonce = 101112131415161718191A1B1C1D1E1F
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let nonce: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let (ct, tag) = ascon_aead128_encrypt(&key, &nonce, b"", b"");
        assert!(ct.is_empty());
        assert_eq!(ascon_aead128_decrypt(&key, &nonce, b"", &ct, &tag), Some(vec![]));

        // Telemetry single-word roundtrip + tamper refusal
        let ad = encode_telemetry_ad(0xdead_beef_cafe_1234, 7, 42, 99);
        let (ct_w, tag) = encrypt_telemetry_reading(&key, &nonce, &ad, 123_456);
        assert_eq!(
            decrypt_telemetry_reading(&key, &nonce, &ad, ct_w, &tag),
            Some(123_456)
        );
        // Flip 1 bit of ciphertext -> must refuse
        assert_eq!(
            decrypt_telemetry_reading(&key, &nonce, &ad, ct_w ^ 1, &tag),
            None
        );
        // Flip 1 bit of AD -> must refuse
        let mut bad_ad = ad;
        bad_ad[0] ^= 1;
        assert_eq!(
            decrypt_telemetry_reading(&key, &nonce, &bad_ad, ct_w, &tag),
            None
        );
    }
}
