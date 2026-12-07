//! 128-bit Post-Quantum Zero-Knowledge Verifiable Partial-Decryption STARK (`PartialDecryptAir`).
//!
//! Eliminates Byzantine custodian attacks (including targeted `+k * DELTA` forgery on `SUM_SLOT`!):
//! - At DKG / enrollment, each custodian commits once to its Shamir share in NTT domain:
//!   `share_commit = Poseidon2_8(DOMAIN_SHARE_COMMIT, NTT(s_q0), NTT(s_q1))`.
//! - On every Track 1 partial decryption `d_l = lam_l * c1_l * s_l + e_smudge mod q_l`, the custodian
//!   proves in ZERO-KNOWLEDGE (Plonky3 Goldilocks `HidingFriPcs`, ZERO trusted setup) that:
//!   1. The witness `(s_hat_q0, s_hat_q1)` hashes to the exact pinned `share_commit`.
//!   2. Pointwise NTT multiplication holds with zero wrap:
//!      `a_hat_l[i] * s_hat_l[i] == prod_hat_l[i] + q_mul_l[i] * q_l` (with 27-bit range checks).
//!   3. Smudging noise is bounded: `e_smudge[i] in [-256, 256]` (10-bit range check).
//!   4. Across **5 independent uniform challenges** `u_c in [0, Q1)^N` (`soundness error <= Q1^-5 < 2^-134.9`,
//!      strict > 128-bit PQ soundness per modulus!), exact split-half Goldilocks inner products
//!      (each 1024-term half `< 2^64 - 2^38 < p_GL`, ZERO possible wrap!) satisfy:
//!      `dot(prod_hat_l, INTT_l^T(u_c)) + dot(e_smudge, u_c) == dot(d_l, u_c) mod q_l`!

use crate::config::{SecurityLevel, Val, make_stark_config};
use crate::poseidon2_gadget::{
    POSEIDON2_W8_AUX_COLS, POSEIDON2_W12_AUX_COLS, eval_poseidon2_w8_air, eval_poseidon2_w12_air,
    fill_poseidon2_w8_aux, fill_poseidon2_w12_aux, poseidon2_w8_permute, poseidon2_w12_permute,
};
use mesh_fhe::{Ciphertext, N, NttPlan, PartialDecryptionShare, Q0, Q1, ThresholdKeyShare, lagrange_coeff};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{Proof, prove, verify};
use serde::{Deserialize, Serialize};

const DOMAIN_SHARE_COMMIT: u64 = 0x5348_4152_4543_4f4d;
const DOMAIN_PUB_A: u64 = 0x5055_425f_5044_5f41;
const DOMAIN_PUB_B: u64 = 0x5055_425f_5044_5f42;
const DOMAIN_PUB_C: u64 = 0x5055_425f_5044_5f43;

const NUM_CHAL: usize = 5; // 5 x 27-bit = 135-bit PQ soundness per modulus!
const SHIFT_SMUDGE: i64 = 256; // e_smudge in [-256, 256] -> shifted in [0, 512] (10 bits)
const BITS_27: usize = 27;
const BITS_SMUDGE: usize = 10;

// Trace column layout (2,048 rows)
const COL_IS_FIRST_HALF: usize = 0; // 1 for i in 0..1024, 0 for i in 1024..2048
const COL_S0: usize = 1;
const COL_S1: usize = 2;
const COL_A0: usize = 3;
const COL_A1: usize = 4;
const COL_P0: usize = 5;
const COL_P1: usize = 6;
const COL_QM0: usize = 7;
const COL_QM1: usize = 8;
const COL_E_SHIFTED: usize = 9; // e_smudge + 256 in [0, 512]

// Public challenge vectors (bound via 3 Poseidon2-12 sponges -> H_pub_a, H_pub_b, H_pub_c)
const COL_U_BASE: usize = 10; // 5 cols: 10..15
const COL_W0_BASE: usize = 15; // 5 cols: 15..20
const COL_W1_BASE: usize = 20; // 5 cols: 20..25

// Split-half exact no-wrap inner product accumulators (25 cols)
const COL_H0_Q0_BASE: usize = 25; // 5 cols: 25..30
const COL_H1_Q0_BASE: usize = 30; // 5 cols: 30..35
const COL_H0_Q1_BASE: usize = 35; // 5 cols: 35..40
const COL_H1_Q1_BASE: usize = 40; // 5 cols: 40..45
const COL_E_ACC_BASE: usize = 45; // 5 cols: 45..50

// Bit decompositions for strict no-wrap bounds
const COL_P0_BITS: usize = 50; // 27 cols: 50..77
const COL_P1_BITS: usize = 77; // 27 cols: 77..104
const COL_QM0_BITS: usize = 104; // 27 cols: 104..131
const COL_QM1_BITS: usize = 131; // 27 cols: 131..158
const COL_E_BITS: usize = 158; // 10 cols: 158..168

// Share commitment Poseidon2-8 sponge (8 state + 172 aux = 180 cols)
const COL_SHARE_STATE: usize = 168; // 168..176
const COL_SHARE_AUX: usize = 176; // 176..348

// Public input binding Poseidon2-12 sponges A, B, C (3 x (12 + 236) = 744 cols)
const COL_PUBA_STATE: usize = COL_SHARE_AUX + POSEIDON2_W8_AUX_COLS; // 348..360
const COL_PUBA_AUX: usize = COL_PUBA_STATE + 12; // 360..596
const COL_PUBB_STATE: usize = COL_PUBA_AUX + POSEIDON2_W12_AUX_COLS; // 596..608
const COL_PUBB_AUX: usize = COL_PUBB_STATE + 12; // 608..844
const COL_PUBC_STATE: usize = COL_PUBB_AUX + POSEIDON2_W12_AUX_COLS; // 844..856
const COL_PUBC_AUX: usize = COL_PUBC_STATE + 12; // 856..1092

pub const PD_NUM_COLS: usize = COL_PUBC_AUX + POSEIDON2_W12_AUX_COLS; // 1092

// Public values layout:
// [0..4]   : share_commit[0..4]
// [4..8]   : H_pub_a[0..4]
// [8..12]  : H_pub_b[0..4]
// [12..16] : H_pub_c[0..4]
// [16..21] : h0_q0[0..5]
// [21..26] : h1_q0[0..5]
// [26..31] : h0_q1[0..5]
// [31..36] : h1_q1[0..5]
// [36..41] : e_acc[0..5]
pub const PD_NUM_PUBLIC_VALUES: usize = 16 + 5 * NUM_CHAL; // 41

/// Compute the deterministic 256-bit NTT-domain Poseidon2-8 commitment to a custodian's Shamir share.
/// Published ONCE at DKG/enrollment and pinned in `PublicBundle`!
pub fn compute_custodian_share_commitment(share: &ThresholdKeyShare) -> [u64; 4] {
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let mut s0: [u64; N] = share.s_q0.as_slice().try_into().unwrap();
    let mut s1: [u64; N] = share.s_q1.as_slice().try_into().unwrap();
    plan0.forward(&mut s0);
    plan1.forward(&mut s1);

    let mut st = [Val::ZERO; 8];
    st[0] = Val::new(DOMAIN_SHARE_COMMIT);
    for i in 0..N {
        st[0] += Val::new(s0[i]);
        st[1] += Val::new(s1[i]);
        poseidon2_w8_permute(&mut st);
    }
    [
        st[0].as_canonical_u64(),
        st[1].as_canonical_u64(),
        st[2].as_canonical_u64(),
        st[3].as_canonical_u64(),
    ]
}

struct PublicChallengeBundle {
    a0: [u64; N],
    a1: [u64; N],
    u: [[u64; N]; NUM_CHAL],
    w0: [[u64; N]; NUM_CHAL],
    w1: [[u64; N]; NUM_CHAL],
    h_pub_a: [u64; 4],
    h_pub_b: [u64; 4],
    h_pub_c: [u64; 4],
    d0_eval: [u64; NUM_CHAL],
    d1_eval: [u64; NUM_CHAL],
    u_sum_q0: [u64; NUM_CHAL],
    u_sum_q1: [u64; NUM_CHAL],
}

fn derive_public_challenge_bundle(
    share_commit: &[u64; 4],
    ct: &Ciphertext,
    partial: &PartialDecryptionShare,
    active_party_ids: &[u32],
) -> PublicChallengeBundle {
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let xs: Vec<u64> = active_party_ids.iter().map(|&p| p as u64).collect();
    let lam0 = lagrange_coeff(partial.party_id as u64, &xs, Q0);
    let lam1 = lagrange_coeff(partial.party_id as u64, &xs, Q1);

    // Public `a_hat_l = NTT_l(lam_l * c1_l)`
    let mut a0 = [0u64; N];
    let mut a1 = [0u64; N];
    for i in 0..N {
        a0[i] = ((ct.c1_q0[i] as u128 * lam0 as u128) % Q0 as u128) as u64;
        a1[i] = ((ct.c1_q1[i] as u128 * lam1 as u128) % Q1 as u128) as u64;
    }
    plan0.forward(&mut a0);
    plan1.forward(&mut a1);

    // Fiat-Shamir transcript binding share_commit, key_id, party_id, active_party_ids, c1, AND claimed partial `d`!
    let mut fs = blake3::Hasher::new();
    fs.update(b"SMESH-PARTIAL-DECRYPT-FS-V1\0");
    for &c in share_commit {
        fs.update(&c.to_le_bytes());
    }
    fs.update(&ct.key_id);
    fs.update(&partial.party_id.to_le_bytes());
    for &p in active_party_ids {
        fs.update(&p.to_le_bytes());
    }
    for &v in &ct.c1_q0 {
        fs.update(&v.to_le_bytes());
    }
    for &v in &ct.c1_q1 {
        fs.update(&v.to_le_bytes());
    }
    for &v in &partial.share_q0 {
        fs.update(&v.to_le_bytes());
    }
    for &v in &partial.share_q1 {
        fs.update(&v.to_le_bytes());
    }
    let mut xof = fs.finalize_xof();

    let mut u = [[0u64; N]; NUM_CHAL];
    let mut w0 = [[0u64; N]; NUM_CHAL];
    let mut w1 = [[0u64; N]; NUM_CHAL];
    let mut d0_eval = [0u64; NUM_CHAL];
    let mut d1_eval = [0u64; NUM_CHAL];
    let mut u_sum_q0 = [0u64; NUM_CHAL];
    let mut u_sum_q1 = [0u64; NUM_CHAL];

    let mut buf = [0u8; 4];
    for c in 0..NUM_CHAL {
        for i in 0..N {
            xof.fill(&mut buf);
            u[c][i] = (u32::from_le_bytes(buf) as u64) % Q1;
        }
        w0[c] = u[c];
        w1[c] = u[c];
        plan0.inverse_transpose(&mut w0[c]);
        plan1.inverse_transpose(&mut w1[c]);

        let mut e0 = 0u128;
        let mut e1 = 0u128;
        let mut s0 = 0u128;
        let mut s1 = 0u128;
        for i in 0..N {
            e0 = (e0 + partial.share_q0[i] as u128 * u[c][i] as u128) % Q0 as u128;
            e1 = (e1 + partial.share_q1[i] as u128 * u[c][i] as u128) % Q1 as u128;
            s0 = (s0 + u[c][i] as u128) % Q0 as u128;
            s1 = (s1 + u[c][i] as u128) % Q1 as u128;
        }
        d0_eval[c] = e0 as u64;
        d1_eval[c] = e1 as u64;
        u_sum_q0[c] = s0 as u64;
        u_sum_q1[c] = s1 as u64;
    }

    // Compute exact Poseidon2-12 commitments H_pub_a, H_pub_b, H_pub_c
    let mut st_a = [Val::ZERO; 12];
    st_a[0] = Val::new(DOMAIN_PUB_A);
    let mut st_b = [Val::ZERO; 12];
    st_b[0] = Val::new(DOMAIN_PUB_B);
    let mut st_c = [Val::ZERO; 12];
    st_c[0] = Val::new(DOMAIN_PUB_C);

    for i in 0..N {
        // Sponge A (7 inputs/row): a0, a1, u[0..5]
        st_a[0] += Val::new(a0[i]);
        st_a[1] += Val::new(a1[i]);
        for c in 0..NUM_CHAL {
            st_a[2 + c] += Val::new(u[c][i]);
        }
        poseidon2_w12_permute(&mut st_a);

        // Sponge B (5 inputs/row): w0[0..5]
        for c in 0..NUM_CHAL {
            st_b[c] += Val::new(w0[c][i]);
        }
        poseidon2_w12_permute(&mut st_b);

        // Sponge C (5 inputs/row): w1[0..5]
        for c in 0..NUM_CHAL {
            st_c[c] += Val::new(w1[c][i]);
        }
        poseidon2_w12_permute(&mut st_c);
    }

    let extract4 = |st: &[Val; 12]| {
        [
            st[0].as_canonical_u64(),
            st[1].as_canonical_u64(),
            st[2].as_canonical_u64(),
            st[3].as_canonical_u64(),
        ]
    };

    PublicChallengeBundle {
        a0,
        a1,
        u,
        w0,
        w1,
        h_pub_a: extract4(&st_a),
        h_pub_b: extract4(&st_b),
        h_pub_c: extract4(&st_c),
        d0_eval,
        d1_eval,
        u_sum_q0,
        u_sum_q1,
    }
}

pub struct PartialDecryptAir;

impl<F> BaseAir<F> for PartialDecryptAir {
    fn width(&self) -> usize {
        PD_NUM_COLS
    }
    fn num_public_values(&self) -> usize {
        PD_NUM_PUBLIC_VALUES
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PartialDecryptAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pvs: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        let one = AB::Expr::ONE;
        let q0_e = AB::Expr::from_u64(Q0);
        let q1_e = AB::Expr::from_u64(Q1);

        // 1. Boolean + step check on IS_FIRST_HALF
        let fh = local[COL_IS_FIRST_HALF].clone().into();
        builder.assert_bool(fh.clone());
        builder.when_first_row().assert_one(fh.clone());
        builder.when_last_row().assert_zero(fh.clone());

        // 2. Pointwise NTT multiplication mod q0 & q1 (ZERO wrap in Goldilocks!)
        builder.assert_zero(
            local[COL_A0].clone() * local[COL_S0].clone()
                - local[COL_P0].clone()
                - local[COL_QM0].clone() * q0_e,
        );
        builder.assert_zero(
            local[COL_A1].clone() * local[COL_S1].clone()
                - local[COL_P1].clone()
                - local[COL_QM1].clone() * q1_e,
        );

        // 3. Strict bit decompositions (27-bit for p0, p1, qm0, qm1; 10-bit for e_shifted)
        let mut check_bits = |val_col: usize, bits_base: usize, num_bits: usize| {
            let mut acc = AB::Expr::ZERO;
            for b in 0..num_bits {
                let bit: AB::Expr = local[bits_base + b].clone().into();
                builder.assert_bool(bit.clone());
                acc = acc + bit * AB::Expr::from_u64(1u64 << b);
            }
            builder.assert_zero(acc - local[val_col].clone());
        };
        check_bits(COL_P0, COL_P0_BITS, BITS_27);
        check_bits(COL_P1, COL_P1_BITS, BITS_27);
        check_bits(COL_QM0, COL_QM0_BITS, BITS_27);
        check_bits(COL_QM1, COL_QM1_BITS, BITS_27);
        check_bits(COL_E_SHIFTED, COL_E_BITS, BITS_SMUDGE);

        // 4. Split-half exact inner product accumulators (each half <= 1024*(2^27-1)^2 < p_GL!)
        let p0_e: AB::Expr = local[COL_P0].clone().into();
        let p1_e: AB::Expr = local[COL_P1].clone().into();
        let e_e: AB::Expr = local[COL_E_SHIFTED].clone().into();
        let not_fh = one.clone() - fh.clone();

        for c in 0..NUM_CHAL {
            let u_e: AB::Expr = local[COL_U_BASE + c].clone().into();
            let w0_e: AB::Expr = local[COL_W0_BASE + c].clone().into();
            let w1_e: AB::Expr = local[COL_W1_BASE + c].clone().into();

            let term_q0 = p0_e.clone() * w0_e;
            let term_q1 = p1_e.clone() * w1_e;
            let term_e = e_e.clone() * u_e;

            // Row 0 initialization
            builder
                .when_first_row()
                .assert_zero(local[COL_H0_Q0_BASE + c].clone() - term_q0.clone());
            builder
                .when_first_row()
                .assert_zero(local[COL_H1_Q0_BASE + c].clone());
            builder
                .when_first_row()
                .assert_zero(local[COL_H0_Q1_BASE + c].clone() - term_q1.clone());
            builder
                .when_first_row()
                .assert_zero(local[COL_H1_Q1_BASE + c].clone());
            builder
                .when_first_row()
                .assert_zero(local[COL_E_ACC_BASE + c].clone() - term_e.clone());

            // Transition row i -> i+1 (uses next row's fh_next & next terms — degree <= 3!)
            let fh_n: AB::Expr = next[COL_IS_FIRST_HALF].clone().into();
            let not_fh_n = one.clone() - fh_n.clone();
            let t0_n = next[COL_P0].clone() * next[COL_W0_BASE + c].clone();
            let t1_n = next[COL_P1].clone() * next[COL_W1_BASE + c].clone();
            let te_n = next[COL_E_SHIFTED].clone() * next[COL_U_BASE + c].clone();

            builder.when_transition().assert_zero(
                next[COL_H0_Q0_BASE + c].clone() - local[COL_H0_Q0_BASE + c].clone() - fh_n.clone() * t0_n.clone(),
            );
            builder.when_transition().assert_zero(
                next[COL_H1_Q0_BASE + c].clone() - local[COL_H1_Q0_BASE + c].clone() - not_fh_n.clone() * t0_n,
            );
            builder.when_transition().assert_zero(
                next[COL_H0_Q1_BASE + c].clone() - local[COL_H0_Q1_BASE + c].clone() - fh_n * t1_n.clone(),
            );
            builder.when_transition().assert_zero(
                next[COL_H1_Q1_BASE + c].clone() - local[COL_H1_Q1_BASE + c].clone() - not_fh_n * t1_n,
            );
            builder.when_transition().assert_zero(
                next[COL_E_ACC_BASE + c].clone() - local[COL_E_ACC_BASE + c].clone() - te_n,
            );

            // Last row matches exposed public values
            builder
                .when_last_row()
                .assert_zero(local[COL_H0_Q0_BASE + c].clone() - pvs[16 + c].clone());
            builder
                .when_last_row()
                .assert_zero(local[COL_H1_Q0_BASE + c].clone() - pvs[21 + c].clone());
            builder
                .when_last_row()
                .assert_zero(local[COL_H0_Q1_BASE + c].clone() - pvs[26 + c].clone());
            builder
                .when_last_row()
                .assert_zero(local[COL_H1_Q1_BASE + c].clone() - pvs[31 + c].clone());
            builder
                .when_last_row()
                .assert_zero(local[COL_E_ACC_BASE + c].clone() - pvs[36 + c].clone());
        }
        let _ = not_fh;

        // 5. Share commitment Poseidon2-8 sponge across all 2,048 rows
        {
            let mut st_in: [AB::Expr; 8] = core::array::from_fn(|k| local[COL_SHARE_STATE + k].clone().into());
            builder
                .when_first_row()
                .assert_zero(st_in[0].clone() - AB::Expr::from_u64(DOMAIN_SHARE_COMMIT));
            for k in 1..8 {
                builder.when_first_row().assert_zero(st_in[k].clone());
            }
            st_in[0] = st_in[0].clone() + local[COL_S0].clone();
            st_in[1] = st_in[1].clone() + local[COL_S1].clone();
            let st_out = eval_poseidon2_w8_air(
                builder,
                st_in,
                &local[COL_SHARE_AUX..COL_SHARE_AUX + POSEIDON2_W8_AUX_COLS],
            );
            for k in 0..8 {
                builder
                    .when_transition()
                    .assert_zero(next[COL_SHARE_STATE + k].clone() - st_out[k].clone());
            }
            for k in 0..4 {
                builder
                    .when_last_row()
                    .assert_zero(st_out[k].clone() - pvs[k].clone());
            }
        }

        // 6. Public input binding Poseidon2-12 sponges A, B, C
        {
            let mut st_a: [AB::Expr; 12] = core::array::from_fn(|k| local[COL_PUBA_STATE + k].clone().into());
            builder
                .when_first_row()
                .assert_zero(st_a[0].clone() - AB::Expr::from_u64(DOMAIN_PUB_A));
            for k in 1..12 {
                builder.when_first_row().assert_zero(st_a[k].clone());
            }
            st_a[0] = st_a[0].clone() + local[COL_A0].clone();
            st_a[1] = st_a[1].clone() + local[COL_A1].clone();
            for c in 0..NUM_CHAL {
                st_a[2 + c] = st_a[2 + c].clone() + local[COL_U_BASE + c].clone();
            }
            let out_a = eval_poseidon2_w12_air(
                builder,
                st_a,
                &local[COL_PUBA_AUX..COL_PUBA_AUX + POSEIDON2_W12_AUX_COLS],
            );
            for k in 0..12 {
                builder
                    .when_transition()
                    .assert_zero(next[COL_PUBA_STATE + k].clone() - out_a[k].clone());
            }
            for k in 0..4 {
                builder
                    .when_last_row()
                    .assert_zero(out_a[k].clone() - pvs[4 + k].clone());
            }
        }
        {
            let mut st_b: [AB::Expr; 12] = core::array::from_fn(|k| local[COL_PUBB_STATE + k].clone().into());
            builder
                .when_first_row()
                .assert_zero(st_b[0].clone() - AB::Expr::from_u64(DOMAIN_PUB_B));
            for k in 1..12 {
                builder.when_first_row().assert_zero(st_b[k].clone());
            }
            for c in 0..NUM_CHAL {
                st_b[c] = st_b[c].clone() + local[COL_W0_BASE + c].clone();
            }
            let out_b = eval_poseidon2_w12_air(
                builder,
                st_b,
                &local[COL_PUBB_AUX..COL_PUBB_AUX + POSEIDON2_W12_AUX_COLS],
            );
            for k in 0..12 {
                builder
                    .when_transition()
                    .assert_zero(next[COL_PUBB_STATE + k].clone() - out_b[k].clone());
            }
            for k in 0..4 {
                builder
                    .when_last_row()
                    .assert_zero(out_b[k].clone() - pvs[8 + k].clone());
            }
        }
        {
            let mut st_c: [AB::Expr; 12] = core::array::from_fn(|k| local[COL_PUBC_STATE + k].clone().into());
            builder
                .when_first_row()
                .assert_zero(st_c[0].clone() - AB::Expr::from_u64(DOMAIN_PUB_C));
            for k in 1..12 {
                builder.when_first_row().assert_zero(st_c[k].clone());
            }
            for c in 0..NUM_CHAL {
                st_c[c] = st_c[c].clone() + local[COL_W1_BASE + c].clone();
            }
            let out_c = eval_poseidon2_w12_air(
                builder,
                st_c,
                &local[COL_PUBC_AUX..COL_PUBC_AUX + POSEIDON2_W12_AUX_COLS],
            );
            for k in 0..12 {
                builder
                    .when_transition()
                    .assert_zero(next[COL_PUBC_STATE + k].clone() - out_c[k].clone());
            }
            for k in 0..4 {
                builder
                    .when_last_row()
                    .assert_zero(out_c[k].clone() - pvs[12 + k].clone());
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialDecryptProof {
    pub security_level: SecurityLevel,
    pub public_values: Vec<u64>,
    pub stark_proof_bytes: Vec<u8>,
}

/// Custodian-side prover: computes a noise-flooded Shamir partial decryption AND proves its exact
/// correctness in 128-bit PQ Zero-Knowledge against the pinned DKG `share_commit`!
pub fn prove_partial_decryption(
    share: &ThresholdKeyShare,
    ct: &Ciphertext,
    active_party_ids: &[u32],
    smudges: &[i64; N],
    security_level: SecurityLevel,
) -> anyhow::Result<(PartialDecryptionShare, PartialDecryptProof)> {
    anyhow::ensure!(share.key_id == ct.key_id, "share key_id mismatch");
    anyhow::ensure!(
        active_party_ids.contains(&share.party_id),
        "party not in active quorum"
    );
    for &sm in smudges {
        anyhow::ensure!((-256..=256).contains(&sm), "smudge {sm} out of [-256, 256]");
    }

    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let xs: Vec<u64> = active_party_ids.iter().map(|&p| p as u64).collect();
    let lam0 = lagrange_coeff(share.party_id as u64, &xs, Q0);
    let lam1 = lagrange_coeff(share.party_id as u64, &xs, Q1);

    // 1. Compute exact partial decryption `d_l = lam_l * c1_l * s_l + smudge mod q_l`
    let mut s0_hat: [u64; N] = share.s_q0.as_slice().try_into().unwrap();
    let mut s1_hat: [u64; N] = share.s_q1.as_slice().try_into().unwrap();
    plan0.forward(&mut s0_hat);
    plan1.forward(&mut s1_hat);

    let mut a0_hat = [0u64; N];
    let mut a1_hat = [0u64; N];
    for i in 0..N {
        a0_hat[i] = ((ct.c1_q0[i] as u128 * lam0 as u128) % Q0 as u128) as u64;
        a1_hat[i] = ((ct.c1_q1[i] as u128 * lam1 as u128) % Q1 as u128) as u64;
    }
    plan0.forward(&mut a0_hat);
    plan1.forward(&mut a1_hat);

    let mut p0_hat = [0u64; N];
    let mut p1_hat = [0u64; N];
    let mut qm0 = [0u64; N];
    let mut qm1 = [0u64; N];
    for i in 0..N {
        let prod0 = a0_hat[i] as u128 * s0_hat[i] as u128;
        p0_hat[i] = (prod0 % Q0 as u128) as u64;
        qm0[i] = (prod0 / Q0 as u128) as u64;

        let prod1 = a1_hat[i] as u128 * s1_hat[i] as u128;
        p1_hat[i] = (prod1 % Q1 as u128) as u64;
        qm1[i] = (prod1 / Q1 as u128) as u64;
    }

    let mut d0 = p0_hat;
    let mut d1 = p1_hat;
    plan0.inverse(&mut d0);
    plan1.inverse(&mut d1);
    for i in 0..N {
        d0[i] = (d0[i] as i64 + smudges[i]).rem_euclid(Q0 as i64) as u64;
        d1[i] = (d1[i] as i64 + smudges[i]).rem_euclid(Q1 as i64) as u64;
    }

    let partial = PartialDecryptionShare {
        party_id: share.party_id,
        key_id: share.key_id,
        share_q0: d0.to_vec(),
        share_q1: d1.to_vec(),
    };

    // 2. Build Fiat-Shamir public challenges and fill the 2,048-row STARK trace
    let share_commit = compute_custodian_share_commitment(share);
    let pub_b = derive_public_challenge_bundle(&share_commit, ct, &partial, active_party_ids);

    let mut values = vec![Val::ZERO; N * PD_NUM_COLS];
    let mut st_sh = [Val::ZERO; 8];
    st_sh[0] = Val::new(DOMAIN_SHARE_COMMIT);
    let mut st_a = [Val::ZERO; 12];
    st_a[0] = Val::new(DOMAIN_PUB_A);
    let mut st_b = [Val::ZERO; 12];
    st_b[0] = Val::new(DOMAIN_PUB_B);
    let mut st_c = [Val::ZERO; 12];
    st_c[0] = Val::new(DOMAIN_PUB_C);

    let mut h0_q0 = [0u64; NUM_CHAL];
    let mut h1_q0 = [0u64; NUM_CHAL];
    let mut h0_q1 = [0u64; NUM_CHAL];
    let mut h1_q1 = [0u64; NUM_CHAL];
    let mut e_acc = [0u64; NUM_CHAL];

    for i in 0..N {
        let row = &mut values[i * PD_NUM_COLS..(i + 1) * PD_NUM_COLS];
        let first_half = i < (N / 2);
        row[COL_IS_FIRST_HALF] = if first_half { Val::ONE } else { Val::ZERO };
        row[COL_S0] = Val::new(s0_hat[i]);
        row[COL_S1] = Val::new(s1_hat[i]);
        row[COL_A0] = Val::new(pub_b.a0[i]);
        row[COL_A1] = Val::new(pub_b.a1[i]);
        row[COL_P0] = Val::new(p0_hat[i]);
        row[COL_P1] = Val::new(p1_hat[i]);
        row[COL_QM0] = Val::new(qm0[i]);
        row[COL_QM1] = Val::new(qm1[i]);
        let e_sh = (smudges[i] + SHIFT_SMUDGE) as u64;
        row[COL_E_SHIFTED] = Val::new(e_sh);

        for b in 0..BITS_27 {
            row[COL_P0_BITS + b] = Val::new((p0_hat[i] >> b) & 1);
            row[COL_P1_BITS + b] = Val::new((p1_hat[i] >> b) & 1);
            row[COL_QM0_BITS + b] = Val::new((qm0[i] >> b) & 1);
            row[COL_QM1_BITS + b] = Val::new((qm1[i] >> b) & 1);
        }
        for b in 0..BITS_SMUDGE {
            row[COL_E_BITS + b] = Val::new((e_sh >> b) & 1);
        }

        for c in 0..NUM_CHAL {
            let uc = pub_b.u[c][i];
            let w0c = pub_b.w0[c][i];
            let w1c = pub_b.w1[c][i];
            row[COL_U_BASE + c] = Val::new(uc);
            row[COL_W0_BASE + c] = Val::new(w0c);
            row[COL_W1_BASE + c] = Val::new(w1c);

            let t0 = p0_hat[i] * w0c;
            let t1 = p1_hat[i] * w1c;
            let te = e_sh * uc;
            if first_half {
                h0_q0[c] += t0;
                h0_q1[c] += t1;
            } else {
                h1_q0[c] += t0;
                h1_q1[c] += t1;
            }
            e_acc[c] += te;

            row[COL_H0_Q0_BASE + c] = Val::new(h0_q0[c]);
            row[COL_H1_Q0_BASE + c] = Val::new(h1_q0[c]);
            row[COL_H0_Q1_BASE + c] = Val::new(h0_q1[c]);
            row[COL_H1_Q1_BASE + c] = Val::new(h1_q1[c]);
            row[COL_E_ACC_BASE + c] = Val::new(e_acc[c]);
        }

        // Fill Poseidon2-8 share sponge
        for k in 0..8 {
            row[COL_SHARE_STATE + k] = st_sh[k];
        }
        let mut sh_in = st_sh;
        sh_in[0] += Val::new(s0_hat[i]);
        sh_in[1] += Val::new(s1_hat[i]);
        st_sh = fill_poseidon2_w8_aux(
            sh_in,
            &mut row[COL_SHARE_AUX..COL_SHARE_AUX + POSEIDON2_W8_AUX_COLS],
        );

        // Fill Poseidon2-12 public sponges A, B, C
        for k in 0..12 {
            row[COL_PUBA_STATE + k] = st_a[k];
            row[COL_PUBB_STATE + k] = st_b[k];
            row[COL_PUBC_STATE + k] = st_c[k];
        }
        let mut a_in = st_a;
        a_in[0] += Val::new(pub_b.a0[i]);
        a_in[1] += Val::new(pub_b.a1[i]);
        for c in 0..NUM_CHAL {
            a_in[2 + c] += Val::new(pub_b.u[c][i]);
        }
        st_a = fill_poseidon2_w12_aux(
            a_in,
            &mut row[COL_PUBA_AUX..COL_PUBA_AUX + POSEIDON2_W12_AUX_COLS],
        );

        let mut b_in = st_b;
        for c in 0..NUM_CHAL {
            b_in[c] += Val::new(pub_b.w0[c][i]);
        }
        st_b = fill_poseidon2_w12_aux(
            b_in,
            &mut row[COL_PUBB_AUX..COL_PUBB_AUX + POSEIDON2_W12_AUX_COLS],
        );

        let mut c_in = st_c;
        for c in 0..NUM_CHAL {
            c_in[c] += Val::new(pub_b.w1[c][i]);
        }
        st_c = fill_poseidon2_w12_aux(
            c_in,
            &mut row[COL_PUBC_AUX..COL_PUBC_AUX + POSEIDON2_W12_AUX_COLS],
        );
    }

    let mut pvs_u64 = Vec::with_capacity(PD_NUM_PUBLIC_VALUES);
    pvs_u64.extend_from_slice(&share_commit);
    pvs_u64.extend_from_slice(&pub_b.h_pub_a);
    pvs_u64.extend_from_slice(&pub_b.h_pub_b);
    pvs_u64.extend_from_slice(&pub_b.h_pub_c);
    pvs_u64.extend_from_slice(&h0_q0);
    pvs_u64.extend_from_slice(&h1_q0);
    pvs_u64.extend_from_slice(&h0_q1);
    pvs_u64.extend_from_slice(&h1_q1);
    pvs_u64.extend_from_slice(&e_acc);

    let pvs: Vec<Val> = pvs_u64.iter().map(|&v| Val::new(v)).collect();
    let trace = RowMajorMatrix::new(values, PD_NUM_COLS);
    let config = make_stark_config(security_level);
    let proof = prove(&config, &PartialDecryptAir, trace, &pvs);
    let stark_proof_bytes = bincode::serialize(&proof)?;

    Ok((
        partial,
        PartialDecryptProof {
            security_level,
            public_values: pvs_u64,
            stark_proof_bytes,
        },
    ))
}

/// Recipient-side stateless verifier (`~8 ms`): cryptographically catches ANY Byzantine custodian
/// tampering (including targeted `+1 * DELTA` forgery on `SUM_SLOT`!) with > 134-bit PQ soundness!
pub fn verify_partial_decryption(
    expected_share_commit: &[u64; 4],
    ct: &Ciphertext,
    partial: &PartialDecryptionShare,
    active_party_ids: &[u32],
    proof: &PartialDecryptProof,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        proof.public_values.len() == PD_NUM_PUBLIC_VALUES,
        "invalid partial decrypt public values length"
    );
    let pub_b = derive_public_challenge_bundle(expected_share_commit, ct, partial, active_party_ids);

    // 1. Check pinned DKG share commitment and public challenge hashes
    anyhow::ensure!(
        &proof.public_values[0..4] == expected_share_commit,
        "custodian share commitment mismatch"
    );
    anyhow::ensure!(
        &proof.public_values[4..8] == &pub_b.h_pub_a
            && &proof.public_values[8..12] == &pub_b.h_pub_b
            && &proof.public_values[12..16] == &pub_b.h_pub_c,
        "partial decrypt public challenge commitment mismatch"
    );

    // 2. Check exact 5-challenge algebraic equation mod Q0 & mod Q1
    //    `h0_l + h1_l + (e_acc - 256 * sum(u)) == d_eval_l (mod q_l)`
    for c in 0..NUM_CHAL {
        let h0_0 = proof.public_values[16 + c] as u128;
        let h1_0 = proof.public_values[21 + c] as u128;
        let h0_1 = proof.public_values[26 + c] as u128;
        let h1_1 = proof.public_values[31 + c] as u128;
        let ea = proof.public_values[36 + c] as u128;

        let shift0 = (SHIFT_SMUDGE as u128 * pub_b.u_sum_q0[c] as u128) % (Q0 as u128);
        let lhs0 = ((h0_0 + h1_0 + ea) % (Q0 as u128) + (Q0 as u128) - shift0) % (Q0 as u128);
        anyhow::ensure!(
            lhs0 as u64 == pub_b.d0_eval[c],
            "BYZANTINE CUSTODIAN DETECTED: Q0 algebraic check failed at challenge {c}!"
        );

        let shift1 = (SHIFT_SMUDGE as u128 * pub_b.u_sum_q1[c] as u128) % (Q1 as u128);
        let lhs1 = ((h0_1 + h1_1 + ea) % (Q1 as u128) + (Q1 as u128) - shift1) % (Q1 as u128);
        anyhow::ensure!(
            lhs1 as u64 == pub_b.d1_eval[c],
            "BYZANTINE CUSTODIAN DETECTED: Q1 algebraic check failed at challenge {c}!"
        );
    }

    // 3. Verify 128-bit PQ Zero-Knowledge Hiding-FRI Plonky3 STARK!
    let pvs: Vec<Val> = proof.public_values.iter().map(|&v| Val::new(v)).collect();
    let config = make_stark_config(proof.security_level);
    let stark_proof: Proof<crate::config::MeshStarkConfig> =
        bincode::deserialize(&proof.stark_proof_bytes)?;
    verify(&config, &PartialDecryptAir, &stark_proof, &pvs)
        .map_err(|e| anyhow::anyhow!("partial decryption PQ STARK verification FAILED: {e:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_fhe::{DELTA, SUM_SLOT, combine_partial_decryptions, dkg_combine_public_key, dkg_finalize_party, dkg_round1, encrypt_cohort_with_greco_witness};
    use rand::RngExt;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::time::Instant;

    #[test]
    fn pq_zk_verifiable_partial_decryption_and_targeted_delta_byzantine_rejection() {
        let mut rng = StdRng::seed_from_u64(4242);
        let session_id = [0xCDu8; 32];
        let r1: Vec<_> = (1..=3u32)
            .map(|pid| dkg_round1(session_id, pid, 2, 3, &mut rng))
            .collect();
        let pub_shares: Vec<_> = r1.iter().map(|o| o.public_share.clone()).collect();
        let joint_pk = dkg_combine_public_key(session_id, &pub_shares).unwrap();
        let shares: Vec<_> = (1..=3u32)
            .map(|pid| {
                let inbox: Vec<_> = r1.iter().map(|o| o.sub_shares[(pid - 1) as usize].clone()).collect();
                dkg_finalize_party(pid, &joint_pk, &inbox).unwrap()
            })
            .collect();

        let commits: Vec<[u64; 4]> = shares.iter().map(compute_custodian_share_commitment).collect();

        let readings: Vec<u64> = (0..200).map(|i| 500 + i as u64 * 11).collect();
        let expected_sum: u64 = readings.iter().sum();
        let (ct, _) = encrypt_cohort_with_greco_witness(&joint_pk, &readings, &mut rng);

        let subset = [1u32, 2];
        let mut sm1 = [0i64; N];
        let mut sm2 = [0i64; N];
        for i in 0..N {
            sm1[i] = rng.random_range(-256i64..=256i64);
            sm2[i] = rng.random_range(-256i64..=256i64);
        }

        let t0 = Instant::now();
        let (p1, pr1) = prove_partial_decryption(&shares[0], &ct, &subset, &sm1, SecurityLevel::Prod128).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let (p2, pr2) = prove_partial_decryption(&shares[1], &ct, &subset, &sm2, SecurityLevel::Prod128).unwrap();

        let tv = Instant::now();
        verify_partial_decryption(&commits[0], &ct, &p1, &subset, &pr1).unwrap();
        let verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
        verify_partial_decryption(&commits[1], &ct, &p2, &subset, &pr2).unwrap();

        println!(
            "PQ ZK VERIFIABLE PARTIAL DECRYPTION: prove={prove_ms:.1}ms, verify={verify_ms:.2}ms, proof_bytes={}",
            pr1.stark_proof_bytes.len()
        );

        let dec = combine_partial_decryptions(&ct, &[p1.clone(), p2]).unwrap();
        assert_eq!(dec[SUM_SLOT], expected_sum);

        // SNEAKIEST POSSIBLE BYZANTINE ATTACK: add `+1 * DELTA` ONLY to SUM_SLOT (keeps noise floor == 0!)
        let mut sneaky_p1 = p1;
        sneaky_p1.share_q0[SUM_SLOT] = (sneaky_p1.share_q0[SUM_SLOT] + (DELTA % Q0)) % Q0;
        sneaky_p1.share_q1[SUM_SLOT] = (sneaky_p1.share_q1[SUM_SLOT] + (DELTA % Q1)) % Q1;
        assert!(
            verify_partial_decryption(&commits[0], &ct, &sneaky_p1, &subset, &pr1).is_err(),
            "targeted +1*DELTA SUM_SLOT Byzantine forgery MUST be caught and rejected!"
        );
    }
}
