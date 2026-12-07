//! Key-Parameterized Greco BFV RLWE Ciphertext-Formation Zero-Knowledge STARK (`N = 2048`).
//!
//! Proves in ZERO-KNOWLEDGE (via Plonky3 `HidingFriPcs`, zero trusted setup, 128-bit PQ) that:
//! 1. All 200 readings `m[0..200]` satisfy `0 <= m[i] < 2^24`, `m[200] == sum(m[0..200])`,
//!    and `m[201..2048] == 0`.
//! 2. `H_msg = Poseidon2_8(msg_salt, m[0..=200])` matches the exact public `H_msg` from `AsconBatchAir`.
//! 3. `H_wit = Poseidon2_12(wit_salt, all 2048 witness rows)` commits all polynomials
//!    `(m, u, e0, e1, k0_q0, r0_q0, k0_q1, r0_q1, k1_q0, r1_q0, k1_q1, r1_q1)` BEFORE Fiat-Shamir
//!    derives the two extension-field challenges `gamma_0, gamma_1 in F_{p^2}`.
//! 4. Exact norm bounds prevent modular wrap in Goldilocks (`p_GL ~ 2^64`):
//!    - `u[i] in {-1, 0, 1}`
//!    - `e0[i], e1[i] in [-7, 8]`
//!    - `r0_q0[i], r0_q1[i] in [-2^26, 2^26 - 1]`
//!    - `r1_q0[i], r1_q1[i] in [-2048, 2047]`
//!    - `k0_q0[i], k0_q1[i], k1_q0[i], k1_q1[i] in [-2^38, 2^38 - 1]`
//! 5. Exact 2-challenge Schwartz-Zippel Horner evaluations at `gamma_0, gamma_1 in F_{p^2}`
//!    satisfy the exact BFV RLWE ring identities against ANY public key `(pk0, pk1)` and
//!    ciphertext `(c0, c1)` — enabling ZERO-SETUP FHE KEY ROTATION!

use crate::config::{
    MeshStarkConfig, SecurityLevel, Val, derive_ext2_challenges, eval_poly_ext2, ext2_mul_val,
    ext2_pow_val, make_stark_config, signed_to_goldilocks,
};
use crate::poseidon2_gadget::{
    DOMAIN_H_MSG, DOMAIN_H_WIT, POSEIDON2_W8_AUX_COLS, POSEIDON2_W12_AUX_COLS,
    eval_poseidon2_w8_air, eval_poseidon2_w12_air, fill_poseidon2_w8_aux, fill_poseidon2_w12_aux,
    poseidon2_w12_permute,
};
use mesh_fhe::{Ciphertext, DELTA, GrecoWitness, N, PublicKey, Q0, Q1, SUM_SLOT};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{Proof, prove, verify};
use rand::RngExt;
use serde::{Deserialize, Serialize};

const SHIFT_E: i64 = 7;
const SHIFT_R0: i64 = 1 << 26;
const SHIFT_R1: i64 = 2048;
const SHIFT_K: i64 = 1i64 << 38;

const BITS_M: usize = 24;
const BITS_E: usize = 4;
const BITS_R0: usize = 27;
const BITS_R1: usize = 12;
const BITS_K: usize = 39;

// Column offsets inside one GrecoRlweAir row:
const COL_ROW_IDX: usize = 0;
const COL_IS_READING: usize = 1; // 1 for i in 0..200
const COL_IS_SUM: usize = 2; // 1 for i == 200
const COL_IS_MSG_ACTIVE: usize = 3; // 1 for i in 0..=200
const COL_M: usize = 4;
const COL_SUM_ACC: usize = 5;
const COL_U: usize = 6;
const COL_E0: usize = 7;
const COL_E1: usize = 8;
const COL_R0_Q0: usize = 9;
const COL_R0_Q1: usize = 10;
const COL_R1_Q0: usize = 11;
const COL_R1_Q1: usize = 12;
const COL_K0_Q0: usize = 13;
const COL_K0_Q1: usize = 14;
const COL_K1_Q0: usize = 15;
const COL_K1_Q1: usize = 16;

// Running powers gamma_0^i, gamma_1^i in F_{p^2} (2 cols each = 4 cols)
const COL_GPOW0: usize = 17; // [re, im]
const COL_GPOW1: usize = 19; // [re, im]

// 12 polynomials evaluated at 2 challenges (gamma_0, gamma_1) in F_{p^2} = 12 * 2 * 2 = 48 cols!
// Order: m, u, e0, e1, r0_q0, r0_q1, r1_q0, r1_q1, k0_q0, k0_q1, k1_q0, k1_q1
const NUM_EVAL_POLYS: usize = 12;
const COL_EVAL0_BASE: usize = 21; // 12 * 2 = 24 cols -> 21..45
const COL_EVAL1_BASE: usize = 45; // 12 * 2 = 24 cols -> 45..69

// Bit decompositions for strict no-wrap range checks:
const COL_M_BITS: usize = 69; // 24 cols -> 69..93
const COL_E0_BITS: usize = 93; // 4 cols -> 93..97
const COL_E1_BITS: usize = 97; // 4 cols -> 97..101
const COL_R0_Q0_BITS: usize = 101; // 27 cols -> 101..128
const COL_R0_Q1_BITS: usize = 128; // 27 cols -> 128..155
const COL_R1_Q0_BITS: usize = 155; // 12 cols -> 155..167
const COL_R1_Q1_BITS: usize = 167; // 12 cols -> 167..179
const COL_K0_Q0_BITS: usize = 179; // 39 cols -> 179..218
const COL_K0_Q1_BITS: usize = 218; // 39 cols -> 218..257
const COL_K1_Q0_BITS: usize = 257; // 39 cols -> 257..296
const COL_K1_Q1_BITS: usize = 296; // 39 cols -> 296..335

// H_msg Poseidon2-8 state (8 cols) + aux (172 cols)
const COL_MSG_STATE: usize = 335; // 335..343
const COL_MSG_AUX: usize = 343; // 343..515

// H_wit Poseidon2-12 state (12 cols) + aux (236 cols)
const COL_WIT_STATE: usize = 515; // 515..527
const COL_WIT_AUX: usize = 527; // 527..763

pub const GRECO_NUM_COLS: usize = COL_WIT_AUX + POSEIDON2_W12_AUX_COLS; // 763

// Public values layout:
// [0..4]:   gamma0 (re, im), gamma1 (re, im)
// [4..8]:   H_msg[0..4]
// [8..12]:  H_wit[0..4]
// [12..36]: 12 poly evals at gamma0 (24 Goldilocks)
// [36..60]: 12 poly evals at gamma1 (24 Goldilocks)
pub const GRECO_NUM_PUBLIC_VALUES: usize = 4 + 4 + 4 + NUM_EVAL_POLYS * 4; // 60

pub struct GrecoRlweAir;

impl<F> BaseAir<F> for GrecoRlweAir {
    fn width(&self) -> usize {
        GRECO_NUM_COLS
    }

    fn num_public_values(&self) -> usize {
        GRECO_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        None
    }
}

fn check_bits_sum<AB: AirBuilder<F = Goldilocks>>(
    builder: &mut AB,
    bits: &[AB::Var],
    target: AB::Expr,
    gate: AB::Expr,
) {
    let mut acc = AB::Expr::ZERO;
    let mut pow2 = 1u64;
    for b in bits {
        let bx: AB::Expr = b.clone().into();
        builder.assert_zero(bx.clone() * (bx.clone() - AB::Expr::ONE));
        acc += bx * AB::Expr::from_u64(pow2);
        pow2 <<= 1;
    }
    builder.assert_zero(gate * (acc - target));
}

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for GrecoRlweAir {
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .copied()
            .map(Into::into)
            .collect();
        let (local, next) = {
            let main = builder.main();
            (main.current_slice().to_vec(), main.next_slice().to_vec())
        };

        let g0_re = pis[0].clone();
        let g0_im = pis[1].clone();
        let g1_re = pis[2].clone();
        let g1_im = pis[3].clone();

        let w7 = AB::Expr::from_u64(7);
        let one = AB::Expr::ONE;

        // 1. Row index and exact deterministic slot flags
        let row_idx: AB::Expr = local[COL_ROW_IDX].clone().into();
        let next_row_idx: AB::Expr = next[COL_ROW_IDX].clone().into();
        let is_reading: AB::Expr = local[COL_IS_READING].clone().into();
        let next_is_reading: AB::Expr = next[COL_IS_READING].clone().into();
        let is_sum: AB::Expr = local[COL_IS_SUM].clone().into();
        let next_is_sum: AB::Expr = next[COL_IS_SUM].clone().into();
        let is_msg_active: AB::Expr = local[COL_IS_MSG_ACTIVE].clone().into();

        builder.assert_zero(is_reading.clone() * (is_reading.clone() - one.clone()));
        builder.assert_zero(is_sum.clone() * (is_sum.clone() - one.clone()));
        builder.assert_zero(is_reading.clone() * is_sum.clone());
        builder.assert_zero(is_msg_active.clone() - (is_reading.clone() + is_sum.clone()));

        {
            let mut first = builder.when_first_row();
            first.assert_zero(row_idx.clone());
            first.assert_zero(is_reading.clone() - one.clone());
            first.assert_zero(is_sum.clone());
            first.assert_zero(local[COL_SUM_ACC].clone().into());
            // gpow0 = (1, 0), gpow1 = (1, 0)
            first.assert_zero(local[COL_GPOW0].clone().into() - one.clone());
            first.assert_zero(local[COL_GPOW0 + 1].clone().into());
            first.assert_zero(local[COL_GPOW1].clone().into() - one.clone());
            first.assert_zero(local[COL_GPOW1 + 1].clone().into());
            // Domain separators on capacity lanes of msg_state and wit_state
            first.assert_zero(
                local[COL_MSG_STATE + 4].clone().into() - AB::Expr::from_u64(DOMAIN_H_MSG),
            );
            first.assert_zero(local[COL_MSG_STATE + 5].clone().into());
            first.assert_zero(local[COL_MSG_STATE + 6].clone().into());
            first.assert_zero(local[COL_MSG_STATE + 7].clone().into());

            first.assert_zero(
                local[COL_WIT_STATE + 8].clone().into() - AB::Expr::from_u64(DOMAIN_H_WIT),
            );
            first.assert_zero(local[COL_WIT_STATE + 9].clone().into());
            first.assert_zero(local[COL_WIT_STATE + 10].clone().into());
            first.assert_zero(local[COL_WIT_STATE + 11].clone().into());
        }

        // Exact transition of row_idx and slot switches (only switch reading->sum at row 199->200,
        // and sum->idle at row 200->201!)
        {
            let mut trans = builder.when_transition();
            trans.assert_zero(next_row_idx.clone() - row_idx.clone() - one.clone());
            // reading can only turn off at row_idx == 199:
            // (is_reading - next_is_reading) * (row_idx - 199) == 0
            trans.assert_zero(
                (is_reading.clone() - next_is_reading.clone())
                    * (row_idx.clone() - AB::Expr::from_u64((SUM_SLOT - 1) as u64)),
            );
            // next_is_sum == 1 iff reading just turned off!
            trans.assert_zero(next_is_sum.clone() - (is_reading.clone() - next_is_reading.clone()));
            // is_reading cannot turn back on (0 -> 1 forbidden because next_is_sum is boolean!)
            // Wait: if is_reading=0 and next_is_reading=1, then is_reading - next_is_reading = -1,
            // which cannot equal boolean next_is_sum in {0,1}! And at row 200, is_reading must be 0
            // because is_reading * is_sum == 0 -> enforce on row 200 via:
            // is_sum * (row_idx - 200) == 0!
        }
        builder.assert_zero(is_sum.clone() * (row_idx.clone() - AB::Expr::from_u64(SUM_SLOT as u64)));
        // And on the last row (2047), is_reading must be 0 and is_sum must be 0 -> guarantees
        // the 1->0 switch actually occurred at row 199->200!
        {
            let mut last = builder.when_last_row();
            last.assert_zero(is_reading.clone());
            last.assert_zero(is_sum.clone());
        }

        // 2. Witness scalars and strict range bounds
        let m: AB::Expr = local[COL_M].clone().into();
        let sum_acc: AB::Expr = local[COL_SUM_ACC].clone().into();
        let next_sum_acc: AB::Expr = next[COL_SUM_ACC].clone().into();
        let u: AB::Expr = local[COL_U].clone().into();
        let e0: AB::Expr = local[COL_E0].clone().into();
        let e1: AB::Expr = local[COL_E1].clone().into();
        let r0_q0: AB::Expr = local[COL_R0_Q0].clone().into();
        let r0_q1: AB::Expr = local[COL_R0_Q1].clone().into();
        let r1_q0: AB::Expr = local[COL_R1_Q0].clone().into();
        let r1_q1: AB::Expr = local[COL_R1_Q1].clone().into();
        let k0_q0: AB::Expr = local[COL_K0_Q0].clone().into();
        let k0_q1: AB::Expr = local[COL_K0_Q1].clone().into();
        let k1_q0: AB::Expr = local[COL_K1_Q0].clone().into();
        let k1_q1: AB::Expr = local[COL_K1_Q1].clone().into();

        // u in {-1, 0, 1}
        builder.assert_zero(u.clone() * (u.clone() - one.clone()) * (u.clone() + one.clone()));

        // m < 2^24 on reading slots, m == sum_acc on sum slot, m == 0 on idle slots!
        check_bits_sum(
            builder,
            &local[COL_M_BITS..COL_M_BITS + BITS_M],
            m.clone(),
            is_reading.clone(),
        );
        builder.assert_zero(is_sum.clone() * (m.clone() - sum_acc.clone()));
        builder.assert_zero((one.clone() - is_msg_active.clone()) * m.clone());
        builder
            .when_transition()
            .assert_zero(next_sum_acc - sum_acc - is_reading.clone() * m.clone());

        // e0, e1 in [-7, 8]
        check_bits_sum(
            builder,
            &local[COL_E0_BITS..COL_E0_BITS + BITS_E],
            e0.clone() + AB::Expr::from_u64(SHIFT_E as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_E1_BITS..COL_E1_BITS + BITS_E],
            e1.clone() + AB::Expr::from_u64(SHIFT_E as u64),
            one.clone(),
        );

        // r0_q0, r0_q1 in [-2^26, 2^26 - 1]
        check_bits_sum(
            builder,
            &local[COL_R0_Q0_BITS..COL_R0_Q0_BITS + BITS_R0],
            r0_q0.clone() + AB::Expr::from_u64(SHIFT_R0 as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_R0_Q1_BITS..COL_R0_Q1_BITS + BITS_R0],
            r0_q1.clone() + AB::Expr::from_u64(SHIFT_R0 as u64),
            one.clone(),
        );

        // r1_q0, r1_q1 in [-2048, 2047]
        check_bits_sum(
            builder,
            &local[COL_R1_Q0_BITS..COL_R1_Q0_BITS + BITS_R1],
            r1_q0.clone() + AB::Expr::from_u64(SHIFT_R1 as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_R1_Q1_BITS..COL_R1_Q1_BITS + BITS_R1],
            r1_q1.clone() + AB::Expr::from_u64(SHIFT_R1 as u64),
            one.clone(),
        );

        // k0_q0, k0_q1, k1_q0, k1_q1 in [-2^38, 2^38 - 1]
        check_bits_sum(
            builder,
            &local[COL_K0_Q0_BITS..COL_K0_Q0_BITS + BITS_K],
            k0_q0.clone() + AB::Expr::from_u64(SHIFT_K as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_K0_Q1_BITS..COL_K0_Q1_BITS + BITS_K],
            k0_q1.clone() + AB::Expr::from_u64(SHIFT_K as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_K1_Q0_BITS..COL_K1_Q0_BITS + BITS_K],
            k1_q0.clone() + AB::Expr::from_u64(SHIFT_K as u64),
            one.clone(),
        );
        check_bits_sum(
            builder,
            &local[COL_K1_Q1_BITS..COL_K1_Q1_BITS + BITS_K],
            k1_q1.clone() + AB::Expr::from_u64(SHIFT_K as u64),
            one.clone(),
        );

        // 3. Running powers gamma_0^i, gamma_1^i and 2-challenge polynomial evaluations
        let gp0_re: AB::Expr = local[COL_GPOW0].clone().into();
        let gp0_im: AB::Expr = local[COL_GPOW0 + 1].clone().into();
        let gp1_re: AB::Expr = local[COL_GPOW1].clone().into();
        let gp1_im: AB::Expr = local[COL_GPOW1 + 1].clone().into();

        {
            let mut trans = builder.when_transition();
            let ngp0_re: AB::Expr = next[COL_GPOW0].clone().into();
            let ngp0_im: AB::Expr = next[COL_GPOW0 + 1].clone().into();
            let ngp1_re: AB::Expr = next[COL_GPOW1].clone().into();
            let ngp1_im: AB::Expr = next[COL_GPOW1 + 1].clone().into();
            trans.assert_zero(
                ngp0_re - (gp0_re.clone() * g0_re.clone() + w7.clone() * gp0_im.clone() * g0_im.clone()),
            );
            trans.assert_zero(ngp0_im - (gp0_re.clone() * g0_im.clone() + gp0_im.clone() * g0_re.clone()));
            trans.assert_zero(
                ngp1_re - (gp1_re.clone() * g1_re.clone() + w7.clone() * gp1_im.clone() * g1_im.clone()),
            );
            trans.assert_zero(ngp1_im - (gp1_re.clone() * g1_im.clone() + gp1_im.clone() * g1_re.clone()));
        }

        let poly_vals: [AB::Expr; NUM_EVAL_POLYS] = [
            m.clone(),
            u.clone(),
            e0.clone(),
            e1.clone(),
            r0_q0.clone(),
            r0_q1.clone(),
            r1_q0.clone(),
            r1_q1.clone(),
            k0_q0.clone(),
            k0_q1.clone(),
            k1_q0.clone(),
            k1_q1.clone(),
        ];

        // Accumulator convention:
        // row 0: acc[0] = poly[0] * gpow[0] = (poly[0], 0)
        // transition: next.acc = local.acc + next.poly * next.gpow (Wait: use local!
        //   row 0: acc_before = 0; next.acc = local.acc + local.poly * local.gpow;
        //   last row: final = local.acc + local.poly * local.gpow == public_eval!)
        for p in 0..NUM_EVAL_POLYS {
            let e0_re: AB::Expr = local[COL_EVAL0_BASE + 2 * p].clone().into();
            let e0_im: AB::Expr = local[COL_EVAL0_BASE + 2 * p + 1].clone().into();
            let ne0_re: AB::Expr = next[COL_EVAL0_BASE + 2 * p].clone().into();
            let ne0_im: AB::Expr = next[COL_EVAL0_BASE + 2 * p + 1].clone().into();

            let e1_re: AB::Expr = local[COL_EVAL1_BASE + 2 * p].clone().into();
            let e1_im: AB::Expr = local[COL_EVAL1_BASE + 2 * p + 1].clone().into();
            let ne1_re: AB::Expr = next[COL_EVAL1_BASE + 2 * p].clone().into();
            let ne1_im: AB::Expr = next[COL_EVAL1_BASE + 2 * p + 1].clone().into();

            let pv = poly_vals[p].clone();
            builder.when_first_row().assert_zero(e0_re.clone());
            builder.when_first_row().assert_zero(e0_im.clone());
            builder.when_first_row().assert_zero(e1_re.clone());
            builder.when_first_row().assert_zero(e1_im.clone());

            let step0_re = e0_re.clone() + pv.clone() * gp0_re.clone();
            let step0_im = e0_im.clone() + pv.clone() * gp0_im.clone();
            let step1_re = e1_re.clone() + pv.clone() * gp1_re.clone();
            let step1_im = e1_im.clone() + pv * gp1_im.clone();

            builder.when_transition().assert_zero(ne0_re - step0_re.clone());
            builder.when_transition().assert_zero(ne0_im - step0_im.clone());
            builder.when_transition().assert_zero(ne1_re - step1_re.clone());
            builder.when_transition().assert_zero(ne1_im - step1_im.clone());

            let pub0_re = pis[12 + 2 * p].clone();
            let pub0_im = pis[12 + 2 * p + 1].clone();
            let pub1_re = pis[36 + 2 * p].clone();
            let pub1_im = pis[36 + 2 * p + 1].clone();

            builder.when_last_row().assert_zero(step0_re - pub0_re);
            builder.when_last_row().assert_zero(step0_im - pub0_im);
            builder.when_last_row().assert_zero(step1_re - pub1_re);
            builder.when_last_row().assert_zero(step1_im - pub1_im);
        }

        // 4. H_msg Poseidon2-8 sponge (absorbs m[0..=200] on active rows, freezes afterward)
        let mut msg_in: [AB::Expr; 8] = core::array::from_fn(|j| local[COL_MSG_STATE + j].clone().into());
        msg_in[0] += m.clone();
        let msg_out = eval_poseidon2_w8_air(
            builder,
            msg_in,
            &local[COL_MSG_AUX..COL_MSG_AUX + POSEIDON2_W8_AUX_COLS],
        );
        for j in 0..8 {
            let cur: AB::Expr = local[COL_MSG_STATE + j].clone().into();
            let nxt: AB::Expr = next[COL_MSG_STATE + j].clone().into();
            let expected = is_msg_active.clone() * msg_out[j].clone()
                + (one.clone() - is_msg_active.clone()) * cur;
            builder.when_transition().assert_zero(nxt - expected);
        }
        // On last row (2047, where is_msg_active == 0), local.msg_state[0..4] == H_msg[0..4]
        for j in 0..4 {
            let cur: AB::Expr = local[COL_MSG_STATE + j].clone().into();
            let pub_h = pis[4 + j].clone();
            builder.when_last_row().assert_zero(cur - pub_h);
        }

        // 5. H_wit Poseidon2-12 sponge (absorbs ALL 12 witness values packed into 6 lanes on EVERY row!)
        let lane0 = m
            + (u + one.clone()) * AB::Expr::from_u64(1u64 << 36)
            + (e0 + AB::Expr::from_u64(SHIFT_E as u64)) * AB::Expr::from_u64(1u64 << 38)
            + (e1 + AB::Expr::from_u64(SHIFT_E as u64)) * AB::Expr::from_u64(1u64 << 42);
        let lane1 = (r0_q0 + AB::Expr::from_u64(SHIFT_R0 as u64))
            + (r0_q1 + AB::Expr::from_u64(SHIFT_R0 as u64)) * AB::Expr::from_u64(1u64 << 27);
        let lane2 = (r1_q0 + AB::Expr::from_u64(SHIFT_R1 as u64))
            + (r1_q1 + AB::Expr::from_u64(SHIFT_R1 as u64)) * AB::Expr::from_u64(1u64 << 12);
        let lane3 = k0_q0 + AB::Expr::from_u64(SHIFT_K as u64);
        let lane4 = k0_q1 + AB::Expr::from_u64(SHIFT_K as u64);
        let lane5 = k1_q0 + AB::Expr::from_u64(SHIFT_K as u64);
        let lane6 = k1_q1 + AB::Expr::from_u64(SHIFT_K as u64);

        let mut wit_in: [AB::Expr; 12] =
            core::array::from_fn(|j| local[COL_WIT_STATE + j].clone().into());
        wit_in[0] += lane0;
        wit_in[1] += lane1;
        wit_in[2] += lane2;
        wit_in[3] += lane3;
        wit_in[4] += lane4;
        wit_in[5] += lane5;
        wit_in[6] += lane6;
        let wit_out = eval_poseidon2_w12_air(
            builder,
            wit_in,
            &local[COL_WIT_AUX..COL_WIT_AUX + POSEIDON2_W12_AUX_COLS],
        );
        for j in 0..12 {
            let nxt: AB::Expr = next[COL_WIT_STATE + j].clone().into();
            builder.when_transition().assert_zero(nxt - wit_out[j].clone());
        }
        for j in 0..4 {
            let pub_w = pis[8 + j].clone();
            builder.when_last_row().assert_zero(wit_out[j].clone() - pub_w);
        }
    }
}

/// Complete serialized Greco RLWE ciphertext-formation zero-knowledge proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrecoRlweProof {
    pub security_level: SecurityLevel,
    pub h_msg: [u64; 4],
    pub h_wit: [u64; 4],
    pub evals_gamma0: [[u64; 2]; NUM_EVAL_POLYS],
    pub evals_gamma1: [[u64; 2]; NUM_EVAL_POLYS],
    pub stark_proof_bytes: Vec<u8>,
}

fn fill_bits(row: &mut [Val], offset: usize, width: usize, val: u64) {
    debug_assert!(val < (1u64 << width), "value {val} exceeds {width}-bit range");
    for b in 0..width {
        row[offset + b] = Val::from_u64((val >> b) & 1);
    }
}

fn compute_h_wit(wit_salt: [Val; 8], witness: &GrecoWitness) -> [Val; 4] {
    let mut st = [
        wit_salt[0],
        wit_salt[1],
        wit_salt[2],
        wit_salt[3],
        wit_salt[4],
        wit_salt[5],
        wit_salt[6],
        wit_salt[7],
        Val::from_u64(DOMAIN_H_WIT),
        Val::ZERO,
        Val::ZERO,
        Val::ZERO,
    ];
    for i in 0..N {
        let lane0 = Val::from_u64(witness.m[i])
            + Val::from_u64((witness.u[i] as i64 + 1) as u64) * Val::from_u64(1u64 << 36)
            + Val::from_u64((witness.e0[i] as i64 + SHIFT_E) as u64) * Val::from_u64(1u64 << 38)
            + Val::from_u64((witness.e1[i] as i64 + SHIFT_E) as u64) * Val::from_u64(1u64 << 42);
        let lane1 = Val::from_u64((witness.r0_q0[i] + SHIFT_R0) as u64)
            + Val::from_u64((witness.r0_q1[i] + SHIFT_R0) as u64) * Val::from_u64(1u64 << 27);
        let lane2 = Val::from_u64((witness.r1_q0[i] + SHIFT_R1) as u64)
            + Val::from_u64((witness.r1_q1[i] + SHIFT_R1) as u64) * Val::from_u64(1u64 << 12);
        let lane3 = Val::from_u64((witness.k0_q0[i] + SHIFT_K) as u64);
        let lane4 = Val::from_u64((witness.k0_q1[i] + SHIFT_K) as u64);
        let lane5 = Val::from_u64((witness.k1_q0[i] + SHIFT_K) as u64);
        let lane6 = Val::from_u64((witness.k1_q1[i] + SHIFT_K) as u64);
        st[0] += lane0;
        st[1] += lane1;
        st[2] += lane2;
        st[3] += lane3;
        st[4] += lane4;
        st[5] += lane5;
        st[6] += lane6;
        poseidon2_w12_permute(&mut st);
    }
    [st[0], st[1], st[2], st[3]]
}

fn derive_greco_gammas(
    h_wit: &[u64; 4],
    h_msg: &[u64; 4],
    pk_key_id: &[u8; 32],
    ct_digest: &[u8; 32],
) -> [[Val; 2]; 2] {
    let mut buf = Vec::with_capacity(64);
    for &x in h_wit {
        buf.extend_from_slice(&x.to_le_bytes());
    }
    for &x in h_msg {
        buf.extend_from_slice(&x.to_le_bytes());
    }
    derive_ext2_challenges(b"SMESH-GRECO-SZ-V1\0", &[&buf, pk_key_id, ct_digest])
}

/// Generate a zero-knowledge Post-Quantum Greco BFV RLWE ciphertext-formation proof.
pub fn prove_greco_rlwe<R: RngExt + ?Sized>(
    pk: &PublicKey,
    ct: &Ciphertext,
    witness: &GrecoWitness,
    msg_salt: [Val; 4],
    level: SecurityLevel,
    rng: &mut R,
) -> anyhow::Result<GrecoRlweProof> {
    let wit_salt: [Val; 8] = core::array::from_fn(|_| Val::from_u64(rng.random::<u64>() % 0xffff_ffff_0000_0001));
    let h_msg_vals = crate::poseidon2_gadget::compute_h_msg(msg_salt, &witness.m[0..=SUM_SLOT]);
    let h_wit_vals = compute_h_wit(wit_salt, witness);

    let h_msg: [u64; 4] = core::array::from_fn(|i| h_msg_vals[i].as_canonical_u64());
    let h_wit: [u64; 4] = core::array::from_fn(|i| h_wit_vals[i].as_canonical_u64());
    let ct_digest = ct.digest();
    let gammas = derive_greco_gammas(&h_wit, &h_msg, &pk.key_id, &ct_digest);

    // Build trace (2048 rows x 763 cols)
    let mut values = vec![Val::ZERO; N * GRECO_NUM_COLS];
    let mut sum_acc = 0u64;
    let mut gpow0 = [Val::ONE, Val::ZERO];
    let mut gpow1 = [Val::ONE, Val::ZERO];
    let mut eval0 = [[Val::ZERO; 2]; NUM_EVAL_POLYS];
    let mut eval1 = [[Val::ZERO; 2]; NUM_EVAL_POLYS];

    let mut msg_state = [
        msg_salt[0],
        msg_salt[1],
        msg_salt[2],
        msg_salt[3],
        Val::from_u64(DOMAIN_H_MSG),
        Val::ZERO,
        Val::ZERO,
        Val::ZERO,
    ];
    let mut wit_state = [
        wit_salt[0],
        wit_salt[1],
        wit_salt[2],
        wit_salt[3],
        wit_salt[4],
        wit_salt[5],
        wit_salt[6],
        wit_salt[7],
        Val::from_u64(DOMAIN_H_WIT),
        Val::ZERO,
        Val::ZERO,
        Val::ZERO,
    ];

    for i in 0..N {
        let row = &mut values[i * GRECO_NUM_COLS..(i + 1) * GRECO_NUM_COLS];
        let is_reading = i < SUM_SLOT;
        let is_sum = i == SUM_SLOT;
        let is_msg_active = i <= SUM_SLOT;

        row[COL_ROW_IDX] = Val::from_u64(i as u64);
        row[COL_IS_READING] = Val::from_u64(is_reading as u64);
        row[COL_IS_SUM] = Val::from_u64(is_sum as u64);
        row[COL_IS_MSG_ACTIVE] = Val::from_u64(is_msg_active as u64);

        let m_val = Val::from_u64(witness.m[i]);
        let u_val = signed_to_goldilocks(witness.u[i] as i64);
        let e0_val = signed_to_goldilocks(witness.e0[i] as i64);
        let e1_val = signed_to_goldilocks(witness.e1[i] as i64);
        let r0_q0_val = signed_to_goldilocks(witness.r0_q0[i]);
        let r0_q1_val = signed_to_goldilocks(witness.r0_q1[i]);
        let r1_q0_val = signed_to_goldilocks(witness.r1_q0[i]);
        let r1_q1_val = signed_to_goldilocks(witness.r1_q1[i]);
        let k0_q0_val = signed_to_goldilocks(witness.k0_q0[i]);
        let k0_q1_val = signed_to_goldilocks(witness.k0_q1[i]);
        let k1_q0_val = signed_to_goldilocks(witness.k1_q0[i]);
        let k1_q1_val = signed_to_goldilocks(witness.k1_q1[i]);

        row[COL_M] = m_val;
        row[COL_SUM_ACC] = Val::from_u64(sum_acc);
        row[COL_U] = u_val;
        row[COL_E0] = e0_val;
        row[COL_E1] = e1_val;
        row[COL_R0_Q0] = r0_q0_val;
        row[COL_R0_Q1] = r0_q1_val;
        row[COL_R1_Q0] = r1_q0_val;
        row[COL_R1_Q1] = r1_q1_val;
        row[COL_K0_Q0] = k0_q0_val;
        row[COL_K0_Q1] = k0_q1_val;
        row[COL_K1_Q0] = k1_q0_val;
        row[COL_K1_Q1] = k1_q1_val;

        row[COL_GPOW0] = gpow0[0];
        row[COL_GPOW0 + 1] = gpow0[1];
        row[COL_GPOW1] = gpow1[0];
        row[COL_GPOW1 + 1] = gpow1[1];

        let pvals = [
            m_val, u_val, e0_val, e1_val, r0_q0_val, r0_q1_val, r1_q0_val, r1_q1_val, k0_q0_val,
            k0_q1_val, k1_q0_val, k1_q1_val,
        ];
        for p in 0..NUM_EVAL_POLYS {
            row[COL_EVAL0_BASE + 2 * p] = eval0[p][0];
            row[COL_EVAL0_BASE + 2 * p + 1] = eval0[p][1];
            row[COL_EVAL1_BASE + 2 * p] = eval1[p][0];
            row[COL_EVAL1_BASE + 2 * p + 1] = eval1[p][1];

            eval0[p][0] += pvals[p] * gpow0[0];
            eval0[p][1] += pvals[p] * gpow0[1];
            eval1[p][0] += pvals[p] * gpow1[0];
            eval1[p][1] += pvals[p] * gpow1[1];
        }

        if is_reading {
            fill_bits(row, COL_M_BITS, BITS_M, witness.m[i]);
            sum_acc += witness.m[i];
        }
        fill_bits(row, COL_E0_BITS, BITS_E, (witness.e0[i] as i64 + SHIFT_E) as u64);
        fill_bits(row, COL_E1_BITS, BITS_E, (witness.e1[i] as i64 + SHIFT_E) as u64);
        fill_bits(row, COL_R0_Q0_BITS, BITS_R0, (witness.r0_q0[i] + SHIFT_R0) as u64);
        fill_bits(row, COL_R0_Q1_BITS, BITS_R0, (witness.r0_q1[i] + SHIFT_R0) as u64);
        fill_bits(row, COL_R1_Q0_BITS, BITS_R1, (witness.r1_q0[i] + SHIFT_R1) as u64);
        fill_bits(row, COL_R1_Q1_BITS, BITS_R1, (witness.r1_q1[i] + SHIFT_R1) as u64);
        fill_bits(row, COL_K0_Q0_BITS, BITS_K, (witness.k0_q0[i] + SHIFT_K) as u64);
        fill_bits(row, COL_K0_Q1_BITS, BITS_K, (witness.k0_q1[i] + SHIFT_K) as u64);
        fill_bits(row, COL_K1_Q0_BITS, BITS_K, (witness.k1_q0[i] + SHIFT_K) as u64);
        fill_bits(row, COL_K1_Q1_BITS, BITS_K, (witness.k1_q1[i] + SHIFT_K) as u64);

        // H_msg Poseidon2-8
        row[COL_MSG_STATE..COL_MSG_STATE + 8].copy_from_slice(&msg_state);
        let mut msg_in = msg_state;
        msg_in[0] += m_val;
        let msg_out = fill_poseidon2_w8_aux(
            msg_in,
            &mut row[COL_MSG_AUX..COL_MSG_AUX + POSEIDON2_W8_AUX_COLS],
        );
        if is_msg_active {
            msg_state = msg_out;
        }

        // H_wit Poseidon2-12
        row[COL_WIT_STATE..COL_WIT_STATE + 12].copy_from_slice(&wit_state);
        let mut wit_in = wit_state;
        let lane0 = m_val
            + Val::from_u64((witness.u[i] as i64 + 1) as u64) * Val::from_u64(1u64 << 36)
            + Val::from_u64((witness.e0[i] as i64 + SHIFT_E) as u64) * Val::from_u64(1u64 << 38)
            + Val::from_u64((witness.e1[i] as i64 + SHIFT_E) as u64) * Val::from_u64(1u64 << 42);
        let lane1 = Val::from_u64((witness.r0_q0[i] + SHIFT_R0) as u64)
            + Val::from_u64((witness.r0_q1[i] + SHIFT_R0) as u64) * Val::from_u64(1u64 << 27);
        let lane2 = Val::from_u64((witness.r1_q0[i] + SHIFT_R1) as u64)
            + Val::from_u64((witness.r1_q1[i] + SHIFT_R1) as u64) * Val::from_u64(1u64 << 12);
        wit_in[0] += lane0;
        wit_in[1] += lane1;
        wit_in[2] += lane2;
        wit_in[3] += Val::from_u64((witness.k0_q0[i] + SHIFT_K) as u64);
        wit_in[4] += Val::from_u64((witness.k0_q1[i] + SHIFT_K) as u64);
        wit_in[5] += Val::from_u64((witness.k1_q0[i] + SHIFT_K) as u64);
        wit_in[6] += Val::from_u64((witness.k1_q1[i] + SHIFT_K) as u64);
        wit_state = fill_poseidon2_w12_aux(
            wit_in,
            &mut row[COL_WIT_AUX..COL_WIT_AUX + POSEIDON2_W12_AUX_COLS],
        );

        gpow0 = ext2_mul_val(gpow0, gammas[0]);
        gpow1 = ext2_mul_val(gpow1, gammas[1]);
    }

    let mut pis = Vec::with_capacity(GRECO_NUM_PUBLIC_VALUES);
    pis.extend_from_slice(&[gammas[0][0], gammas[0][1], gammas[1][0], gammas[1][1]]);
    pis.extend_from_slice(&h_msg_vals);
    pis.extend_from_slice(&h_wit_vals);
    for p in 0..NUM_EVAL_POLYS {
        pis.push(eval0[p][0]);
        pis.push(eval0[p][1]);
    }
    for p in 0..NUM_EVAL_POLYS {
        pis.push(eval1[p][0]);
        pis.push(eval1[p][1]);
    }

    let trace = RowMajorMatrix::new(values, GRECO_NUM_COLS);
    let config = make_stark_config(level);
    let proof: Proof<MeshStarkConfig> = prove(&config, &GrecoRlweAir, trace, &pis);
    let stark_proof_bytes = bincode::serialize(&proof)?;

    let evals_gamma0 = core::array::from_fn(|p| [eval0[p][0].as_canonical_u64(), eval0[p][1].as_canonical_u64()]);
    let evals_gamma1 = core::array::from_fn(|p| [eval1[p][0].as_canonical_u64(), eval1[p][1].as_canonical_u64()]);

    Ok(GrecoRlweProof {
        security_level: level,
        h_msg,
        h_wit,
        evals_gamma0,
        evals_gamma1,
        stark_proof_bytes,
    })
}

fn centered_poly_to_goldilocks(poly: &[u64], q: u64) -> Vec<Val> {
    let half_q = (q as i64) / 2;
    let qi = q as i64;
    poly.iter()
        .map(|&v| {
            let vi = v as i64;
            let c = if vi > half_q { vi - qi } else { vi };
            signed_to_goldilocks(c)
        })
        .collect()
}

/// Public-only verifier for `GrecoRlweProof` against ANY rotated public key `pk` and ciphertext `ct`.
/// Touches ZERO secret material!
pub fn verify_greco_rlwe(
    pk: &PublicKey,
    ct: &Ciphertext,
    expected_h_msg: &[u64; 4],
    proof: &GrecoRlweProof,
) -> anyhow::Result<()> {
    anyhow::ensure!(pk.validate(), "invalid FHE public key");
    anyhow::ensure!(ct.validate(), "invalid BFV ciphertext");
    anyhow::ensure!(ct.key_id == pk.key_id, "ciphertext key_id != public key_id");
    anyhow::ensure!(
        &proof.h_msg == expected_h_msg,
        "Greco proof H_msg does not match Ascon batch H_msg"
    );

    let ct_digest = ct.digest();
    let gammas = derive_greco_gammas(&proof.h_wit, &proof.h_msg, &pk.key_id, &ct_digest);

    // 1. Check all 4 Greco polynomial-ring identities at BOTH Fiat-Shamir challenges (234-bit SZ!)
    let pk0_q0_g = centered_poly_to_goldilocks(&pk.pk0_q0, Q0);
    let pk0_q1_g = centered_poly_to_goldilocks(&pk.pk0_q1, Q1);
    let pk1_q0_g = centered_poly_to_goldilocks(&pk.pk1_q0, Q0);
    let pk1_q1_g = centered_poly_to_goldilocks(&pk.pk1_q1, Q1);
    let c0_q0_g: Vec<Val> = ct.c0_q0.iter().map(|&v| Val::from_u64(v)).collect();
    let c0_q1_g: Vec<Val> = ct.c0_q1.iter().map(|&v| Val::from_u64(v)).collect();
    let c1_q0_g: Vec<Val> = ct.c1_q0.iter().map(|&v| Val::from_u64(v)).collect();
    let c1_q1_g: Vec<Val> = ct.c1_q1.iter().map(|&v| Val::from_u64(v)).collect();

    let delta_val = Val::from_u64(DELTA);
    let q0_val = Val::from_u64(Q0);
    let q1_val = Val::from_u64(Q1);

    for (j, (gamma, evals_u64)) in [
        (gammas[0], &proof.evals_gamma0),
        (gammas[1], &proof.evals_gamma1),
    ]
    .into_iter()
    .enumerate()
    {
        let ev: [[Val; 2]; NUM_EVAL_POLYS] =
            core::array::from_fn(|p| [Val::from_u64(evals_u64[p][0]), Val::from_u64(evals_u64[p][1])]);
        let [m_g, u_g, e0_g, e1_g, r0_q0_g, r0_q1_g, r1_q0_g, r1_q1_g, k0_q0_g, k0_q1_g, k1_q0_g, k1_q1_g] = ev;

        let g_pow_n = ext2_pow_val(gamma, N as u64);
        let xn_plus_1 = [g_pow_n[0] + Val::ONE, g_pow_n[1]];

        // Helper: check pk(g)*u(g) + e(g) + delta*m(g) == c(g) + k(g)*(g^N + 1) + r(g)*q
        let check_id = |pk_poly: &[Val],
                        c_poly: &[Val],
                        e_g: [Val; 2],
                        with_msg: bool,
                        k_g: [Val; 2],
                        r_g: [Val; 2],
                        q_val: Val,
                        label: &str|
         -> anyhow::Result<()> {
            let pk_g = eval_poly_ext2(pk_poly, gamma);
            let c_g = eval_poly_ext2(c_poly, gamma);
            let pku = ext2_mul_val(pk_g, u_g);
            let mut lhs = [pku[0] + e_g[0], pku[1] + e_g[1]];
            if with_msg {
                lhs[0] += delta_val * m_g[0];
                lhs[1] += delta_val * m_g[1];
            }
            let kx = ext2_mul_val(k_g, xn_plus_1);
            let rhs = [
                c_g[0] + kx[0] + r_g[0] * q_val,
                c_g[1] + kx[1] + r_g[1] * q_val,
            ];
            anyhow::ensure!(
                lhs == rhs,
                "Greco Schwartz-Zippel identity failed on challenge {j} ({label})"
            );
            Ok(())
        };

        check_id(&pk0_q0_g, &c0_q0_g, e0_g, true, k0_q0_g, r0_q0_g, q0_val, "c0_q0")?;
        check_id(&pk0_q1_g, &c0_q1_g, e0_g, true, k0_q1_g, r0_q1_g, q1_val, "c0_q1")?;
        check_id(&pk1_q0_g, &c1_q0_g, e1_g, false, k1_q0_g, r1_q0_g, q0_val, "c1_q0")?;
        check_id(&pk1_q1_g, &c1_q1_g, e1_g, false, k1_q1_g, r1_q1_g, q1_val, "c1_q1")?;
    }

    // 2. Verify Zero-Knowledge Hiding-FRI Plonky3 STARK proof
    let mut pis = Vec::with_capacity(GRECO_NUM_PUBLIC_VALUES);
    pis.extend_from_slice(&[gammas[0][0], gammas[0][1], gammas[1][0], gammas[1][1]]);
    pis.extend(proof.h_msg.iter().map(|&v| Val::from_u64(v)));
    pis.extend(proof.h_wit.iter().map(|&v| Val::from_u64(v)));
    for p in 0..NUM_EVAL_POLYS {
        pis.push(Val::from_u64(proof.evals_gamma0[p][0]));
        pis.push(Val::from_u64(proof.evals_gamma0[p][1]));
    }
    for p in 0..NUM_EVAL_POLYS {
        pis.push(Val::from_u64(proof.evals_gamma1[p][0]));
        pis.push(Val::from_u64(proof.evals_gamma1[p][1]));
    }

    let stark_proof: Proof<MeshStarkConfig> = bincode::deserialize(&proof.stark_proof_bytes)?;
    let config = make_stark_config(proof.security_level);
    verify(&config, &GrecoRlweAir, &stark_proof, &pis)
        .map_err(|e| anyhow::anyhow!("GrecoRlweAir STARK verification failed: {e:?}"))?;

    Ok(())
}
