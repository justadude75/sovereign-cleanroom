//! Pure-Symmetric Sensor-Side PASTA-3 Keystream (`T = 16`, 512-bit state, 4-round `F_65537`).
//!
//! Tier-0 edge devices run this lightweight symmetric cipher to emit fixed `48 B` wire frames
//! (LoRa SF12 `51 B` MTU compatible) without requiring any FHE or ZK library on the sensor.

pub const PASTA_T: u64 = 65_537;
pub const PASTA_BRANCH: usize = 16;
pub const PASTA_FEISTEL_ROUNDS: usize = 3;

pub fn pasta_affine_params(
    nonce: &[u8; 16],
    round: usize,
) -> (
    [[u64; PASTA_BRANCH]; PASTA_BRANCH],
    [[u64; PASTA_BRANCH]; PASTA_BRANCH],
    [u64; PASTA_BRANCH],
    [u64; PASTA_BRANCH],
) {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-PASTA3-FULL4R-AFFINE-V2\0");
    h.update(nonce);
    h.update(&(round as u32).to_le_bytes());
    let mut xof = h.finalize_xof();

    let mut next_ft = || -> u64 {
        let mut buf = [0u8; 4];
        xof.fill(&mut buf);
        u32::from_le_bytes(buf) as u64 % PASTA_T
    };

    let mut build_mat = || -> [[u64; PASTA_BRANCH]; PASTA_BRANCH] {
        let small = [1u64, PASTA_T - 1];
        let mut c = [0u64; PASTA_BRANCH];
        for ci in &mut c {
            *ci = small[(next_ft() as usize) % small.len()];
        }
        let mut m = [[0u64; PASTA_BRANCH]; PASTA_BRANCH];
        for i in 0..PASTA_BRANCH {
            if i + 1 < PASTA_BRANCH {
                m[i][i + 1] = 1;
            } else {
                for k in 0..PASTA_BRANCH {
                    m[i][k] = c[k];
                }
            }
        }
        m
    };

    let ml = build_mat();
    let mr = build_mat();
    let cl: [u64; PASTA_BRANCH] = core::array::from_fn(|_| next_ft());
    let cr: [u64; PASTA_BRANCH] = core::array::from_fn(|_| next_ft());
    (ml, mr, cl, cr)
}

/// Evaluate pure-symmetric 4-round PASTA-3 keystream over `F_65537` for Tier-0 sensor encryption.
pub fn pasta3_keystream_plain(
    key_l: &[u64; PASTA_BRANCH],
    key_r: &[u64; PASTA_BRANCH],
    nonce: &[u8; 16],
) -> [u64; PASTA_BRANCH] {
    let mut xl = *key_l;
    let mut xr = *key_r;

    let apply_affine = |x: &mut [u64; PASTA_BRANCH],
                        m: &[[u64; PASTA_BRANCH]; PASTA_BRANCH],
                        c: &[u64; PASTA_BRANCH]| {
        let mut y = [0u64; PASTA_BRANCH];
        for i in 0..PASTA_BRANCH {
            let mut acc = c[i];
            for j in 0..PASTA_BRANCH {
                acc = (acc + m[i][j] * x[j]) % PASTA_T;
            }
            y[i] = acc;
        }
        *x = y;
    };

    let mix_branches = |l: &mut [u64; PASTA_BRANCH], r: &mut [u64; PASTA_BRANCH]| {
        for i in 0..PASTA_BRANCH {
            let sum = (l[i] + r[i]) % PASTA_T;
            l[i] = (l[i] + sum) % PASTA_T;
            r[i] = (r[i] + sum) % PASTA_T;
        }
    };

    for r in 0..PASTA_FEISTEL_ROUNDS {
        let (ml, mr, cl, cr) = pasta_affine_params(nonce, r);
        apply_affine(&mut xl, &ml, &cl);
        apply_affine(&mut xr, &mr, &cr);
        mix_branches(&mut xl, &mut xr);
        let prev_l = xl;
        let prev_r = xr;
        for i in 1..PASTA_BRANCH {
            xl[i] = (prev_l[i] + (prev_l[i - 1] * prev_l[i - 1]) % PASTA_T) % PASTA_T;
            xr[i] = (prev_r[i] + (prev_r[i - 1] * prev_r[i - 1]) % PASTA_T) % PASTA_T;
        }
    }

    let (ml, mr, cl, cr) = pasta_affine_params(nonce, PASTA_FEISTEL_ROUNDS);
    apply_affine(&mut xl, &ml, &cl);
    apply_affine(&mut xr, &mr, &cr);
    mix_branches(&mut xl, &mut xr);
    for i in 0..PASTA_BRANCH {
        xl[i] = (xl[i] * xl[i]) % PASTA_T;
    }
    xl
}
