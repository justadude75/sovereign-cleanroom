//! 200-Source NIST SP 800-232 Ascon-AEAD128 Batch Opening + Poseidon2 Keytag + Range + Sum
//! Zero-Knowledge Post-Quantum STARK (`N = 8,192` rows, strict degree 3 -> `log_quotient_degree = 1`).
//!
//! Layout (`SOURCE_STRIDE = 40` rows/source x `200` sources = `8,000` active rows <= `8,192`):
//!   0      : 1-row Poseidon2-8 Keytag verification (reuses `COL_P2_AUX`!) + absorb keytag
//!   1..=12 : 12 AEAD Init Ascon-p12 rounds (row 1 initializes AEAD state & absorbs nonce0, nonce1)
//!   13     : Post-init XOR key & AD (reuses `COL_CARRY` in degree 2!) + absorb ad0, ad1
//!   14..=21: 8 AEAD AD Ascon-p8 rounds
//!   22     : Decrypt + 24-bit range check + finalize prep (reuses `COL_CARRY`!) + absorb ct_word + sum
//!   23..=34: 12 AEAD Finalization Ascon-p12 rounds
//!   35     : Tag verification (reuses `COL_CARRY`!) + absorb tag0, tag1 + step H_msg(cur_reading)
//!   36     : On source 199 ONLY (`is_final_sum`): step H_msg(sum_acc)
//!   37..=39: Idle carry-over

use crate::config::{
    MeshStarkConfig, SecurityLevel, Val, derive_ext2_challenges, ext2_mul_val, make_stark_config,
};
use crate::poseidon2_gadget::{
    DOMAIN_H_MSG, POSEIDON2_W8_AUX_COLS, eval_poseidon2_w8_air, fill_poseidon2_w8_aux,
};
use mesh_proto::{
    ASCON_AEAD128_IV, COHORT_SIZE, CohortBatch, EnrolledSourceSecret, POSEIDON2_KEYTAG_DOMAIN,
    ROUND_CONSTANTS_8, ROUND_CONSTANTS_12, SourceRoster, ascon_round, encode_telemetry_ad,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{Proof, prove, verify};
use serde::{Deserialize, Serialize};

pub const SOURCE_STRIDE: usize = 40;
pub const ACTIVE_ROWS: usize = COHORT_SIZE * SOURCE_STRIDE; // 8,000
pub const ASCON_TRACE_HEIGHT: usize = 8_192; // 2^13

// Column layout:
const COL_IS_ACTIVE: usize = 0;
const COL_IS_FINAL_SUM: usize = 1;
const COL_SOURCE_IDX: usize = 2;
const COL_CUR_READING: usize = 3;
const COL_SUM_ACC: usize = 4;
const COL_ACTIVE_P22: usize = 5; // == is_active * p22 (keeps transition constraints degree 2!)
const COL_STEP_MSG: usize = 6; // == is_active * p35 + is_final_sum
const COL_MSG_ABSORB: usize = 7; // == p35 * cur_reading + is_final_sum * sum_acc

// Cyclic one-hot phase ring (40 cols -> 8..48)
const COL_PHASE: usize = 8;

// 2-challenge public packet RLC accumulators + running powers in F_{p^2} (8 cols -> 48..56)
const COL_BPOW0: usize = 48;
const COL_BPOW1: usize = 50;
const COL_RLC0: usize = 52;
const COL_RLC1: usize = 54;

// Ascon 320-bit state (5 x 64 bits -> 56..376)
const COL_X: usize = 56;
// Constant 128-bit secret key across the source's 40 rows (2 x 64 bits -> 376..504)
const COL_K: usize = 376;
// Ascon round S-box intermediates & carries:
const COL_A0: usize = 504; // 64
const COL_A2: usize = 568; // 64
const COL_A4: usize = 632; // 64
const COL_B: usize = 696; // 320 -> 696..1016
const COL_Y0: usize = 1016; // 64
const COL_Y1: usize = 1080; // 64
const COL_Y3: usize = 1144; // 64
const COL_CARRY: usize = 1208; // 320 -> 1208..1528 (reused for degree-2 XORs on phases 13, 22, 35!)

// Reusable 128-bit boundary auxiliary bits (ad0/ad1 on p13, pt on p22, tag0/tag1 on p35)
const COL_AUX0: usize = 1528; // 64 -> 1528..1592
const COL_AUX1: usize = 1592; // 64 -> 1592..1656

// Pre-combined scalar absorbed into public packet RLC
const COL_ABSORB_LIN: usize = 1656;

// Shared Poseidon2-8 gadget (used for Keytag on phase 0 and H_msg on phases 35 & 36!)
const COL_MSG_STATE: usize = 1657; // 8 -> 1657..1665
const COL_P2_IN: usize = 1665; // 8 -> 1665..1673
const COL_P2_AUX: usize = 1673; // 172 -> 1673..1845

pub const ASCON_NUM_COLS: usize = COL_P2_AUX + POSEIDON2_W8_AUX_COLS; // 1845

// Public values:
// [0]:     deployment_tag_lo32
// [1]:     (deployment_tag >> 32) ^ POSEIDON2_KEYTAG_DOMAIN
// [2]:     epoch
// [3..7]:  beta0 (re, im), beta1 (re, im)
// [7]:     limb_mix
// [8..12]: expected_rlc0 (re, im), expected_rlc1 (re, im)
// [12..16]: H_msg[0..4]
pub const ASCON_NUM_PUBLIC_VALUES: usize = 16;

const ROTATIONS: [(usize, usize); 5] = [(19, 28), (61, 39), (1, 6), (10, 17), (7, 41)];

const fn phase_round_constant(p: usize) -> Option<u64> {
    if p >= 1 && p <= 12 {
        Some(ROUND_CONSTANTS_12[p - 1])
    } else if p >= 14 && p <= 21 {
        Some(ROUND_CONSTANTS_8[p - 14])
    } else if p >= 23 && p <= 34 {
        Some(ROUND_CONSTANTS_12[p - 23])
    } else {
        None
    }
}

pub struct AsconBatchAir;

impl<F> BaseAir<F> for AsconBatchAir {
    fn width(&self) -> usize {
        ASCON_NUM_COLS
    }

    fn num_public_values(&self) -> usize {
        ASCON_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

fn pack_u32_expr<AB: AirBuilder<F = Goldilocks>>(bits: &[AB::Var]) -> AB::Expr {
    debug_assert_eq!(bits.len(), 32);
    let mut acc = AB::Expr::ZERO;
    let mut pow = 1u64;
    for b in bits {
        acc += AB::Expr::from(b.clone()) * AB::Expr::from_u64(pow);
        pow <<= 1;
    }
    acc
}

fn combine_4_u32_val(limbs: [u64; 4], mix: Val) -> Val {
    let m2 = mix * mix;
    let m3 = m2 * mix;
    Val::from_u64(limbs[0])
        + Val::from_u64(limbs[1]) * mix
        + Val::from_u64(limbs[2]) * m2
        + Val::from_u64(limbs[3]) * m3
}

fn combine_4_u32_expr<AB: AirBuilder<F = Goldilocks>>(
    limbs: [AB::Expr; 4],
    mix: AB::Expr,
) -> AB::Expr {
    let m2 = mix.clone() * mix.clone();
    let m3 = m2.clone() * mix.clone();
    limbs[0].clone() + limbs[1].clone() * mix + limbs[2].clone() * m2 + limbs[3].clone() * m3
}

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for AsconBatchAir {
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

        let dep_lo = pis[0].clone();
        let dep_hi_dom = pis[1].clone();
        let epoch_pub = pis[2].clone();
        let b0_re = pis[3].clone();
        let b0_im = pis[4].clone();
        let b1_re = pis[5].clone();
        let b1_im = pis[6].clone();
        let limb_mix = pis[7].clone();

        let one = AB::Expr::ONE;
        let two = AB::Expr::from_u64(2);
        let w7 = AB::Expr::from_u64(7);

        let is_active: AB::Expr = local[COL_IS_ACTIVE].clone().into();
        let next_is_active: AB::Expr = next[COL_IS_ACTIVE].clone().into();
        let is_final_sum: AB::Expr = local[COL_IS_FINAL_SUM].clone().into();
        let source_idx: AB::Expr = local[COL_SOURCE_IDX].clone().into();
        let next_source_idx: AB::Expr = next[COL_SOURCE_IDX].clone().into();
        let cur_reading: AB::Expr = local[COL_CUR_READING].clone().into();
        let next_cur_reading: AB::Expr = next[COL_CUR_READING].clone().into();
        let sum_acc: AB::Expr = local[COL_SUM_ACC].clone().into();
        let next_sum_acc: AB::Expr = next[COL_SUM_ACC].clone().into();
        let active_p22: AB::Expr = local[COL_ACTIVE_P22].clone().into();
        let step_msg: AB::Expr = local[COL_STEP_MSG].clone().into();
        let msg_absorb: AB::Expr = local[COL_MSG_ABSORB].clone().into();

        builder.assert_zero(is_active.clone() * (is_active.clone() - one.clone()));
        builder.assert_zero(is_final_sum.clone() * (is_final_sum.clone() - one.clone()));

        // 1. Cyclic 40-step one-hot phase ring
        let mut phase_sum = AB::Expr::ZERO;
        for p in 0..SOURCE_STRIDE {
            let ph: AB::Expr = local[COL_PHASE + p].clone().into();
            builder.assert_zero(ph.clone() * (ph.clone() - one.clone()));
            phase_sum += ph;
        }
        builder.assert_zero(phase_sum - one.clone());

        let p0: AB::Expr = local[COL_PHASE].clone().into();
        let p1: AB::Expr = local[COL_PHASE + 1].clone().into();
        let p13: AB::Expr = local[COL_PHASE + 13].clone().into();
        let p22: AB::Expr = local[COL_PHASE + 22].clone().into();
        let p35: AB::Expr = local[COL_PHASE + 35].clone().into();
        let p36: AB::Expr = local[COL_PHASE + 36].clone().into();
        let p39: AB::Expr = local[COL_PHASE + 39].clone().into();

        // Helper selector columns (degree 2, non-transition -> keeps all transition constraints <= degree 2!)
        builder.assert_zero(active_p22.clone() - is_active.clone() * p22.clone());
        builder.assert_zero(step_msg.clone() - (is_active.clone() * p35.clone() + is_final_sum.clone()));
        builder.assert_zero(
            msg_absorb.clone() - (p35.clone() * cur_reading.clone() + is_final_sum.clone() * sum_acc.clone()),
        );

        {
            let mut first = builder.when_first_row();
            first.assert_zero(is_active.clone() - one.clone());
            first.assert_zero(source_idx.clone());
            first.assert_zero(sum_acc.clone());
            first.assert_zero(p0.clone() - one.clone());
            first.assert_zero(local[COL_BPOW0].clone().into() - one.clone());
            first.assert_zero(local[COL_BPOW0 + 1].clone().into());
            first.assert_zero(local[COL_BPOW1].clone().into() - one.clone());
            first.assert_zero(local[COL_BPOW1 + 1].clone().into());
            first.assert_zero(local[COL_RLC0].clone().into());
            first.assert_zero(local[COL_RLC0 + 1].clone().into());
            first.assert_zero(local[COL_RLC1].clone().into());
            first.assert_zero(local[COL_RLC1 + 1].clone().into());
            first.assert_zero(
                local[COL_MSG_STATE + 4].clone().into() - AB::Expr::from_u64(DOMAIN_H_MSG),
            );
            first.assert_zero(local[COL_MSG_STATE + 5].clone().into());
            first.assert_zero(local[COL_MSG_STATE + 6].clone().into());
            first.assert_zero(local[COL_MSG_STATE + 7].clone().into());
        }

        {
            let mut trans = builder.when_transition();
            for p in 0..SOURCE_STRIDE {
                let cur_p: AB::Expr = local[COL_PHASE + p].clone().into();
                let nxt_p: AB::Expr = next[COL_PHASE + ((p + 1) % SOURCE_STRIDE)].clone().into();
                trans.assert_zero(nxt_p - cur_p);
            }
            trans.assert_zero(next_source_idx - source_idx.clone() - is_active.clone() * p39.clone());
            let drop_active = is_active.clone() - next_is_active;
            trans.assert_zero(drop_active.clone() * (drop_active.clone() - one.clone()));
            trans.assert_zero(
                drop_active.clone() * (source_idx.clone() - AB::Expr::from_u64((COHORT_SIZE - 1) as u64)),
            );
            trans.assert_zero(drop_active * (one.clone() - p39.clone()));
            let keep_same = one.clone() - p39.clone();
            for j in 0..128 {
                let kj: AB::Expr = local[COL_K + j].clone().into();
                let nkj: AB::Expr = next[COL_K + j].clone().into();
                trans.assert_zero(keep_same.clone() * (nkj - kj));
            }
            trans.assert_zero(keep_same * (next_cur_reading - cur_reading.clone()));
            trans.assert_zero(next_sum_acc - sum_acc - active_p22.clone() * cur_reading);
        }

        {
            let mut last = builder.when_last_row();
            last.assert_zero(is_active.clone());
            last.assert_zero(source_idx.clone() - AB::Expr::from_u64(COHORT_SIZE as u64));
        }

        builder.assert_zero(is_final_sum.clone() * (one.clone() - p36));
        builder.assert_zero(is_final_sum.clone() * (one.clone() - is_active.clone()));
        builder.assert_zero(
            is_final_sum * (source_idx.clone() - AB::Expr::from_u64((COHORT_SIZE - 1) as u64)),
        );

        // 2. Boolean checks
        for j in 0..320 {
            let xj: AB::Expr = local[COL_X + j].clone().into();
            builder.assert_zero(xj.clone() * (xj - one.clone()));
            let cj: AB::Expr = local[COL_CARRY + j].clone().into();
            builder.assert_zero(cj.clone() * (cj - one.clone()));
        }
        for j in 0..128 {
            let kj: AB::Expr = local[COL_K + j].clone().into();
            builder.assert_zero(kj.clone() * (kj - one.clone()));
        }
        for j in 0..64 {
            let a0: AB::Expr = local[COL_AUX0 + j].clone().into();
            let a1: AB::Expr = local[COL_AUX1 + j].clone().into();
            builder.assert_zero(a0.clone() * (a0 - one.clone()));
            builder.assert_zero(a1.clone() * (a1 - one.clone()));
        }

        // 3. Round constants and Ascon S-box + linear diffusion
        let mut rc_bit_expr: [AB::Expr; 8] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut is_ascon_round = AB::Expr::ZERO;
        for p in 0..SOURCE_STRIDE {
            if let Some(rc) = phase_round_constant(p) {
                let ph: AB::Expr = local[COL_PHASE + p].clone().into();
                is_ascon_round += ph.clone();
                for bit in 0..8 {
                    if ((rc >> bit) & 1) == 1 {
                        rc_bit_expr[bit] += ph.clone();
                    }
                }
            }
        }

        for j in 0..64 {
            let x0: AB::Expr = local[COL_X + j].clone().into();
            let x1: AB::Expr = local[COL_X + 64 + j].clone().into();
            let x2_raw: AB::Expr = local[COL_X + 128 + j].clone().into();
            let x3: AB::Expr = local[COL_X + 192 + j].clone().into();
            let x4: AB::Expr = local[COL_X + 256 + j].clone().into();

            let x2 = if j < 8 {
                x2_raw.clone() + rc_bit_expr[j].clone() - two.clone() * x2_raw * rc_bit_expr[j].clone()
            } else {
                x2_raw
            };

            let a0: AB::Expr = local[COL_A0 + j].clone().into();
            let a2: AB::Expr = local[COL_A2 + j].clone().into();
            let a4: AB::Expr = local[COL_A4 + j].clone().into();
            builder.assert_zero(a0.clone() - (x0.clone() + x4.clone() - two.clone() * x0 * x4.clone()));
            builder.assert_zero(a2.clone() - (x2.clone() + x1.clone() - two.clone() * x2 * x1.clone()));
            builder.assert_zero(a4.clone() - (x4.clone() + x3.clone() - two.clone() * x4 * x3.clone()));

            let a = [a0, x1, a2, x3, a4];
            for k in 0..5 {
                let bk: AB::Expr = local[COL_B + k * 64 + j].clone().into();
                let ak = a[k].clone();
                let ak1 = a[(k + 1) % 5].clone();
                let ak2 = a[(k + 2) % 5].clone();
                let rhs = ak.clone() + (one.clone() - ak1) * ak2 * (one.clone() - two.clone() * ak);
                builder.assert_zero(bk - rhs);
            }

            let b0: AB::Expr = local[COL_B + j].clone().into();
            let b1: AB::Expr = local[COL_B + 64 + j].clone().into();
            let b2: AB::Expr = local[COL_B + 128 + j].clone().into();
            let b3: AB::Expr = local[COL_B + 192 + j].clone().into();
            let b4: AB::Expr = local[COL_B + 256 + j].clone().into();

            let y0: AB::Expr = local[COL_Y0 + j].clone().into();
            let y1: AB::Expr = local[COL_Y1 + j].clone().into();
            let y3: AB::Expr = local[COL_Y3 + j].clone().into();
            builder.assert_zero(y1 - (b1.clone() + b0.clone() - two.clone() * b1 * b0.clone()));
            builder.assert_zero(y0 - (b0.clone() + b4.clone() - two.clone() * b0 * b4));
            builder.assert_zero(y3 - (b3.clone() + b2.clone() - two.clone() * b3 * b2));
        }

        // Diffusion on Ascon rounds (degree 2 x when_transition = degree 3!)
        for w in 0..5 {
            let (r1, r2) = ROTATIONS[w];
            for j in 0..64 {
                let y_of = |idx: usize| -> AB::Expr {
                    match w {
                        0 => local[COL_Y0 + idx].clone().into(),
                        1 => local[COL_Y1 + idx].clone().into(),
                        2 => one.clone() - AB::Expr::from(local[COL_B + 128 + idx].clone()),
                        3 => local[COL_Y3 + idx].clone().into(),
                        _ => local[COL_B + 256 + idx].clone().into(),
                    }
                };
                let sum3 = y_of(j) + y_of((j + r1) % 64) + y_of((j + r2) % 64);
                let nxt_x: AB::Expr = next[COL_X + w * 64 + j].clone().into();
                let car: AB::Expr = local[COL_CARRY + w * 64 + j].clone().into();
                builder
                    .when_transition()
                    .assert_zero(is_ascon_round.clone() * (sum3 - nxt_x - two.clone() * car));
            }
        }

        // 4. Phase boundary constraints (ALL <= degree 2 inside when_transition -> total <= degree 3!)

        // Phase 1 (AEAD Init): x0 = ASCON_AEAD128_IV, x1 = k0, x2 = k1
        for j in 0..64 {
            let iv_bit = AB::Expr::from_u64((ASCON_AEAD128_IV >> j) & 1);
            let x0: AB::Expr = local[COL_X + j].clone().into();
            let x1: AB::Expr = local[COL_X + 64 + j].clone().into();
            let x2: AB::Expr = local[COL_X + 128 + j].clone().into();
            let k0: AB::Expr = local[COL_K + j].clone().into();
            let k1: AB::Expr = local[COL_K + 64 + j].clone().into();
            builder.assert_zero(p1.clone() * (x0 - iv_bit));
            builder.assert_zero(p1.clone() * (x1 - k0));
            builder.assert_zero(p1.clone() * (x2 - k1));
        }

        // Phase 13 (Post-init XOR using carry -> degree 2 x trans = degree 3!):
        // x0 + aux0 == nx0 + 2*car0, x1 + aux1 == nx1 + 2*car1, nx2 == x2,
        // x3 + k0 == nx3 + 2*car3, x4 + k1 == nx4 + 2*car4
        {
            let mut trans = builder.when_transition();
            for j in 0..64 {
                let lx0: AB::Expr = local[COL_X + j].clone().into();
                let lx1: AB::Expr = local[COL_X + 64 + j].clone().into();
                let lx2: AB::Expr = local[COL_X + 128 + j].clone().into();
                let lx3: AB::Expr = local[COL_X + 192 + j].clone().into();
                let lx4: AB::Expr = local[COL_X + 256 + j].clone().into();
                let nx0: AB::Expr = next[COL_X + j].clone().into();
                let nx1: AB::Expr = next[COL_X + 64 + j].clone().into();
                let nx2: AB::Expr = next[COL_X + 128 + j].clone().into();
                let nx3: AB::Expr = next[COL_X + 192 + j].clone().into();
                let nx4: AB::Expr = next[COL_X + 256 + j].clone().into();
                let k0: AB::Expr = local[COL_K + j].clone().into();
                let k1: AB::Expr = local[COL_K + 64 + j].clone().into();
                let ad0: AB::Expr = local[COL_AUX0 + j].clone().into();
                let ad1: AB::Expr = local[COL_AUX1 + j].clone().into();
                let c0: AB::Expr = local[COL_CARRY + j].clone().into();
                let c1: AB::Expr = local[COL_CARRY + 64 + j].clone().into();
                let c3: AB::Expr = local[COL_CARRY + 192 + j].clone().into();
                let c4: AB::Expr = local[COL_CARRY + 256 + j].clone().into();

                trans.assert_zero(p13.clone() * (lx0 + ad0 - nx0 - two.clone() * c0));
                trans.assert_zero(p13.clone() * (lx1 + ad1 - nx1 - two.clone() * c1));
                trans.assert_zero(p13.clone() * (nx2 - lx2));
                trans.assert_zero(p13.clone() * (lx3 + k0 - nx3 - two.clone() * c3));
                trans.assert_zero(p13.clone() * (lx4 + k1 - nx4 - two.clone() * c4));
            }
        }

        // Phase 22 (Decrypt + 24-bit range + Finalize prep using carry -> degree 2 x trans = degree 3!)
        for j in 24..64 {
            let pt_hi: AB::Expr = local[COL_AUX0 + j].clone().into();
            builder.assert_zero(p22.clone() * pt_hi);
        }
        let reading_from_bits = {
            let mut acc = AB::Expr::ZERO;
            let mut pow = 1u64;
            for j in 0..24 {
                acc += AB::Expr::from(local[COL_AUX0 + j].clone()) * AB::Expr::from_u64(pow);
                pow <<= 1;
            }
            acc
        };
        builder.assert_zero(
            p22.clone() * (AB::Expr::from(local[COL_CUR_READING].clone()) - reading_from_bits),
        );
        {
            let mut trans = builder.when_transition();
            for j in 0..64 {
                let lx0: AB::Expr = local[COL_X + j].clone().into();
                let lx1: AB::Expr = local[COL_X + 64 + j].clone().into();
                let lx2: AB::Expr = local[COL_X + 128 + j].clone().into();
                let lx3: AB::Expr = local[COL_X + 192 + j].clone().into();
                let lx4: AB::Expr = local[COL_X + 256 + j].clone().into();
                let nx0: AB::Expr = next[COL_X + j].clone().into();
                let nx1: AB::Expr = next[COL_X + 64 + j].clone().into();
                let nx2: AB::Expr = next[COL_X + 128 + j].clone().into();
                let nx3: AB::Expr = next[COL_X + 192 + j].clone().into();
                let nx4: AB::Expr = next[COL_X + 256 + j].clone().into();
                let k0: AB::Expr = local[COL_K + j].clone().into();
                let k1: AB::Expr = local[COL_K + 64 + j].clone().into();
                let ptb: AB::Expr = local[COL_AUX0 + j].clone().into();
                let c0: AB::Expr = local[COL_CARRY + j].clone().into();
                let c2: AB::Expr = local[COL_CARRY + 128 + j].clone().into();
                let c3: AB::Expr = local[COL_CARRY + 192 + j].clone().into();

                trans.assert_zero(p22.clone() * (lx0 + ptb - nx0 - two.clone() * c0));
                if j == 0 {
                    trans.assert_zero(p22.clone() * (nx1 - (one.clone() - lx1)));
                } else {
                    trans.assert_zero(p22.clone() * (nx1 - lx1));
                }
                trans.assert_zero(p22.clone() * (lx2 + k0 - nx2 - two.clone() * c2));
                trans.assert_zero(p22.clone() * (lx3 + k1 - nx3 - two.clone() * c3));
                if j == 63 {
                    trans.assert_zero(p22.clone() * (nx4 - (one.clone() - lx4)));
                } else {
                    trans.assert_zero(p22.clone() * (nx4 - lx4));
                }
            }
        }

        // Phase 35 (Tag check using carry -> degree 2, non-transition!)
        for j in 0..64 {
            let lx3: AB::Expr = local[COL_X + 192 + j].clone().into();
            let lx4: AB::Expr = local[COL_X + 256 + j].clone().into();
            let k0: AB::Expr = local[COL_K + j].clone().into();
            let k1: AB::Expr = local[COL_K + 64 + j].clone().into();
            let t0: AB::Expr = local[COL_AUX0 + j].clone().into();
            let t1: AB::Expr = local[COL_AUX1 + j].clone().into();
            let c3: AB::Expr = local[COL_CARRY + 192 + j].clone().into();
            let c4: AB::Expr = local[COL_CARRY + 256 + j].clone().into();
            builder.assert_zero(p35.clone() * (lx3 + k0 - t0 - two.clone() * c3));
            builder.assert_zero(p35.clone() * (lx4 + k1 - t1 - two.clone() * c4));
        }

        // 5. Shared Poseidon2-8 gadget:
        //    - On phase 0: computes keytag = Poseidon2_8(k0_lo, k0_hi, k1_lo, k1_hi, source_idx, epoch, dep_lo, dep_hi_dom)
        //    - On phases != 0: computes msg_out = Poseidon2_8(msg_state + [msg_absorb, 0..0])
        let keytag_in: [AB::Expr; 8] = [
            pack_u32_expr::<AB>(&local[COL_K..COL_K + 32]),
            pack_u32_expr::<AB>(&local[COL_K + 32..COL_K + 64]),
            pack_u32_expr::<AB>(&local[COL_K + 64..COL_K + 96]),
            pack_u32_expr::<AB>(&local[COL_K + 96..COL_K + 128]),
            source_idx.clone(),
            epoch_pub,
            dep_lo,
            dep_hi_dom,
        ];
        let p2_in: [AB::Expr; 8] = core::array::from_fn(|j| local[COL_P2_IN + j].clone().into());
        for j in 0..8 {
            let msg_j: AB::Expr = if j == 0 {
                AB::Expr::from(local[COL_MSG_STATE].clone()) + msg_absorb.clone()
            } else {
                local[COL_MSG_STATE + j].clone().into()
            };
            builder.assert_zero(p0.clone() * (p2_in[j].clone() - keytag_in[j].clone()));
            builder.assert_zero((one.clone() - p0.clone()) * (p2_in[j].clone() - msg_j));
        }
        let p2_out = eval_poseidon2_w8_air(
            builder,
            p2_in,
            &local[COL_P2_AUX..COL_P2_AUX + POSEIDON2_W8_AUX_COLS],
        );
        // Update msg_state on step_msg (degree 2 x trans = degree 3!)
        for j in 0..8 {
            let cur: AB::Expr = local[COL_MSG_STATE + j].clone().into();
            let nxt: AB::Expr = next[COL_MSG_STATE + j].clone().into();
            let expected = step_msg.clone() * p2_out[j].clone() + (one.clone() - step_msg.clone()) * cur;
            builder.when_transition().assert_zero(nxt - expected);
        }
        for j in 0..4 {
            let cur: AB::Expr = local[COL_MSG_STATE + j].clone().into();
            builder.when_last_row().assert_zero(cur - pis[12 + j].clone());
        }

        // 6. Public Packet RLC binding ALL 5 boundary rows (phases 0, 1, 13, 22, 35)
        let abs_lin: AB::Expr = local[COL_ABSORB_LIN].clone().into();

        // Phase 0: Poseidon2-8 keytag (p2_out[0], p2_out[1]) directly!
        let lin0 = p2_out[0].clone() + p2_out[1].clone() * limb_mix.clone();
        // Phase 1: nonce0, nonce1 from local.x3, local.x4
        let lin1 = combine_4_u32_expr::<AB>(
            [
                pack_u32_expr::<AB>(&local[COL_X + 192..COL_X + 224]),
                pack_u32_expr::<AB>(&local[COL_X + 224..COL_X + 256]),
                pack_u32_expr::<AB>(&local[COL_X + 256..COL_X + 288]),
                pack_u32_expr::<AB>(&local[COL_X + 288..COL_X + 320]),
            ],
            limb_mix.clone(),
        );
        // Phase 13: ad0, ad1 from local.aux0, local.aux1
        let lin13 = combine_4_u32_expr::<AB>(
            [
                pack_u32_expr::<AB>(&local[COL_AUX0..COL_AUX0 + 32]),
                pack_u32_expr::<AB>(&local[COL_AUX0 + 32..COL_AUX0 + 64]),
                pack_u32_expr::<AB>(&local[COL_AUX1..COL_AUX1 + 32]),
                pack_u32_expr::<AB>(&local[COL_AUX1 + 32..COL_AUX1 + 64]),
            ],
            limb_mix.clone(),
        );
        // Phase 22: ct_word from next.x0 + source_idx
        let lin22 = combine_4_u32_expr::<AB>(
            [
                pack_u32_expr::<AB>(&next[COL_X..COL_X + 32]),
                pack_u32_expr::<AB>(&next[COL_X + 32..COL_X + 64]),
                source_idx,
                AB::Expr::ZERO,
            ],
            limb_mix.clone(),
        );
        // Phase 35: tag0, tag1 from local.aux0, local.aux1
        let lin35 = combine_4_u32_expr::<AB>(
            [
                pack_u32_expr::<AB>(&local[COL_AUX0..COL_AUX0 + 32]),
                pack_u32_expr::<AB>(&local[COL_AUX0 + 32..COL_AUX0 + 64]),
                pack_u32_expr::<AB>(&local[COL_AUX1..COL_AUX1 + 32]),
                pack_u32_expr::<AB>(&local[COL_AUX1 + 32..COL_AUX1 + 64]),
            ],
            limb_mix,
        );

        builder.assert_zero(is_active.clone() * p0.clone() * (abs_lin.clone() - lin0));
        builder.assert_zero(is_active.clone() * p1.clone() * (abs_lin.clone() - lin1));
        builder.assert_zero(is_active.clone() * p13.clone() * (abs_lin.clone() - lin13));
        builder.when_transition().assert_zero(active_p22 * (abs_lin.clone() - lin22));
        builder.assert_zero(is_active.clone() * p35.clone() * (abs_lin.clone() - lin35));

        let is_absorb = p0 + p1 + p13 + p22 + p35;
        builder.assert_zero((one.clone() - is_absorb) * abs_lin.clone());
        builder.assert_zero((one - is_active) * abs_lin.clone());

        let bp0_re: AB::Expr = local[COL_BPOW0].clone().into();
        let bp0_im: AB::Expr = local[COL_BPOW0 + 1].clone().into();
        let bp1_re: AB::Expr = local[COL_BPOW1].clone().into();
        let bp1_im: AB::Expr = local[COL_BPOW1 + 1].clone().into();
        let rlc0_re: AB::Expr = local[COL_RLC0].clone().into();
        let rlc0_im: AB::Expr = local[COL_RLC0 + 1].clone().into();
        let rlc1_re: AB::Expr = local[COL_RLC1].clone().into();
        let rlc1_im: AB::Expr = local[COL_RLC1 + 1].clone().into();

        {
            let mut trans = builder.when_transition();
            let nbp0_re: AB::Expr = next[COL_BPOW0].clone().into();
            let nbp0_im: AB::Expr = next[COL_BPOW0 + 1].clone().into();
            let nbp1_re: AB::Expr = next[COL_BPOW1].clone().into();
            let nbp1_im: AB::Expr = next[COL_BPOW1 + 1].clone().into();
            let nrlc0_re: AB::Expr = next[COL_RLC0].clone().into();
            let nrlc0_im: AB::Expr = next[COL_RLC0 + 1].clone().into();
            let nrlc1_re: AB::Expr = next[COL_RLC1].clone().into();
            let nrlc1_im: AB::Expr = next[COL_RLC1 + 1].clone().into();

            trans.assert_zero(nbp0_re - (bp0_re.clone() * b0_re.clone() + w7.clone() * bp0_im.clone() * b0_im.clone()));
            trans.assert_zero(nbp0_im - (bp0_re.clone() * b0_im + bp0_im.clone() * b0_re));
            trans.assert_zero(nbp1_re - (bp1_re.clone() * b1_re.clone() + w7 * bp1_im.clone() * b1_im.clone()));
            trans.assert_zero(nbp1_im - (bp1_re.clone() * b1_im + bp1_im.clone() * b1_re));

            trans.assert_zero(nrlc0_re - rlc0_re.clone() - abs_lin.clone() * bp0_re);
            trans.assert_zero(nrlc0_im - rlc0_im.clone() - abs_lin.clone() * bp0_im);
            trans.assert_zero(nrlc1_re - rlc1_re.clone() - abs_lin.clone() * bp1_re);
            trans.assert_zero(nrlc1_im - rlc1_im.clone() - abs_lin * bp1_im);
        }
        {
            let mut last = builder.when_last_row();
            last.assert_zero(rlc0_re - pis[8].clone());
            last.assert_zero(rlc0_im - pis[9].clone());
            last.assert_zero(rlc1_re - pis[10].clone());
            last.assert_zero(rlc1_im - pis[11].clone());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsconBatchProof {
    pub security_level: SecurityLevel,
    pub h_msg: [u64; 4],
    pub stark_proof_bytes: Vec<u8>,
}

fn derive_ascon_challenges(roster: &SourceRoster, batch: &CohortBatch) -> ([[Val; 2]; 2], Val) {
    let rd = roster.digest();
    let bd = batch.batch_digest();
    let betas = derive_ext2_challenges(b"SMESH-ASCON-RLC-V2\0", &[&rd, &bd]);
    let mix_pair = derive_ext2_challenges(b"SMESH-ASCON-MIX-V2\0", &[&rd, &bd]);
    (betas, mix_pair[0][0])
}

fn compute_expected_packet_rlc(
    roster: &SourceRoster,
    batch: &CohortBatch,
    betas: [[Val; 2]; 2],
    limb_mix: Val,
) -> ([Val; 2], [Val; 2]) {
    let mut rlc0 = [Val::ZERO, Val::ZERO];
    let mut rlc1 = [Val::ZERO, Val::ZERO];
    let mut bp0 = [Val::ONE, Val::ZERO];
    let mut bp1 = [Val::ONE, Val::ZERO];

    let mut row_idx = 0usize;
    for s in 0..COHORT_SIZE {
        let pub_src = &roster.sources[s];
        let pkt = &batch.packets[s];
        let kt0 = u64::from_le_bytes(pub_src.keytag[0..8].try_into().unwrap());
        let kt1 = u64::from_le_bytes(pub_src.keytag[8..16].try_into().unwrap());
        let n0 = u64::from_le_bytes(pkt.nonce[0..8].try_into().unwrap());
        let n1 = u64::from_le_bytes(pkt.nonce[8..16].try_into().unwrap());
        let ad = encode_telemetry_ad(batch.deployment_tag, batch.epoch, pkt.source_id, pkt.counter);
        let mut ad_pad = [0u8; 16];
        ad_pad[..15].copy_from_slice(&ad);
        ad_pad[15] = 0x01;
        let ad0 = u64::from_le_bytes(ad_pad[0..8].try_into().unwrap());
        let ad1 = u64::from_le_bytes(ad_pad[8..16].try_into().unwrap());
        let ct = pkt.ct_word;
        let t0 = u64::from_le_bytes(pkt.tag[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(pkt.tag[8..16].try_into().unwrap());

        let lin0 = Val::from_u64(kt0) + Val::from_u64(kt1) * limb_mix;
        let lin1 = combine_4_u32_val(
            [n0 & 0xffff_ffff, n0 >> 32, n1 & 0xffff_ffff, n1 >> 32],
            limb_mix,
        );
        let lin13 = combine_4_u32_val(
            [ad0 & 0xffff_ffff, ad0 >> 32, ad1 & 0xffff_ffff, ad1 >> 32],
            limb_mix,
        );
        let lin22 = combine_4_u32_val([ct & 0xffff_ffff, ct >> 32, s as u64, 0], limb_mix);
        let lin35 = combine_4_u32_val(
            [t0 & 0xffff_ffff, t0 >> 32, t1 & 0xffff_ffff, t1 >> 32],
            limb_mix,
        );

        for p in 0..SOURCE_STRIDE {
            let abs = match p {
                0 => lin0,
                1 => lin1,
                13 => lin13,
                22 => lin22,
                35 => lin35,
                _ => Val::ZERO,
            };
            if abs != Val::ZERO {
                rlc0[0] += abs * bp0[0];
                rlc0[1] += abs * bp0[1];
                rlc1[0] += abs * bp1[0];
                rlc1[1] += abs * bp1[1];
            }
            if row_idx + 1 < ASCON_TRACE_HEIGHT {
                bp0 = ext2_mul_val(bp0, betas[0]);
                bp1 = ext2_mul_val(bp1, betas[1]);
            }
            row_idx += 1;
        }
    }
    (rlc0, rlc1)
}

fn write_u64_bits(dst: &mut [Val], offset: usize, w: u64) {
    for j in 0..64 {
        dst[offset + j] = Val::from_u64((w >> j) & 1);
    }
}

fn fill_ascon_round_intermediates(row: &mut [Val], state: [u64; 5], rc: u64, fill_diff_carries: bool) {
    let x0 = state[0];
    let x1 = state[1];
    let x2 = state[2] ^ rc;
    let x3 = state[3];
    let x4 = state[4];

    let a0 = x0 ^ x4;
    let a1 = x1;
    let a2 = x2 ^ x1;
    let a3 = x3;
    let a4 = x4 ^ x3;

    let t0 = (!a0) & a1;
    let t1 = (!a1) & a2;
    let t2 = (!a2) & a3;
    let t3 = (!a3) & a4;
    let t4 = (!a4) & a0;

    let b0 = a0 ^ t1;
    let b1 = a1 ^ t2;
    let b2 = a2 ^ t3;
    let b3 = a3 ^ t4;
    let b4 = a4 ^ t0;

    let y1 = b1 ^ b0;
    let y0 = b0 ^ b4;
    let y3 = b3 ^ b2;
    let y2 = !b2;
    let y4 = b4;

    write_u64_bits(row, COL_A0, a0);
    write_u64_bits(row, COL_A2, a2);
    write_u64_bits(row, COL_A4, a4);
    write_u64_bits(row, COL_B, b0);
    write_u64_bits(row, COL_B + 64, b1);
    write_u64_bits(row, COL_B + 128, b2);
    write_u64_bits(row, COL_B + 192, b3);
    write_u64_bits(row, COL_B + 256, b4);
    write_u64_bits(row, COL_Y0, y0);
    write_u64_bits(row, COL_Y1, y1);
    write_u64_bits(row, COL_Y3, y3);

    if fill_diff_carries {
        let y = [y0, y1, y2, y3, y4];
        for w in 0..5 {
            let (r1, r2) = ROTATIONS[w];
            let mut car = 0u64;
            for j in 0..64 {
                let s = ((y[w] >> j) & 1)
                    + ((y[w] >> ((j + r1) % 64)) & 1)
                    + ((y[w] >> ((j + r2) % 64)) & 1);
                if s >= 2 {
                    car |= 1u64 << j;
                }
            }
            write_u64_bits(row, COL_CARRY + w * 64, car);
        }
    }
}

pub fn prove_ascon_batch(
    roster: &SourceRoster,
    secrets: &[EnrolledSourceSecret],
    batch: &CohortBatch,
    readings: &[u64],
    msg_salt: [Val; 4],
    level: SecurityLevel,
) -> anyhow::Result<AsconBatchProof> {
    anyhow::ensure!(roster.sources.len() == COHORT_SIZE);
    anyhow::ensure!(secrets.len() == COHORT_SIZE);
    anyhow::ensure!(batch.packets.len() == COHORT_SIZE);
    anyhow::ensure!(readings.len() == COHORT_SIZE);

    let (betas, limb_mix) = derive_ascon_challenges(roster, batch);
    let (exp_rlc0, exp_rlc1) = compute_expected_packet_rlc(roster, batch, betas, limb_mix);

    let dep_lo = Val::from_u64(batch.deployment_tag & 0xffff_ffff);
    let dep_hi_dom = Val::from_u64((batch.deployment_tag >> 32) ^ POSEIDON2_KEYTAG_DOMAIN);
    let epoch_val = Val::from_u64(batch.epoch as u64);

    let mut values = vec![Val::ZERO; ASCON_TRACE_HEIGHT * ASCON_NUM_COLS];

    let mut bp0 = [Val::ONE, Val::ZERO];
    let mut bp1 = [Val::ONE, Val::ZERO];
    let mut rlc0 = [Val::ZERO, Val::ZERO];
    let mut rlc1 = [Val::ZERO, Val::ZERO];
    let mut sum_acc = 0u64;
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

    for s in 0..COHORT_SIZE {
        let sec = &secrets[s];
        let pkt = &batch.packets[s];
        let reading = readings[s];
        let k0 = u64::from_le_bytes(sec.aead_key[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(sec.aead_key[8..16].try_into().unwrap());
        let n0 = u64::from_le_bytes(pkt.nonce[0..8].try_into().unwrap());
        let n1 = u64::from_le_bytes(pkt.nonce[8..16].try_into().unwrap());
        let ad = encode_telemetry_ad(batch.deployment_tag, batch.epoch, pkt.source_id, pkt.counter);
        let mut ad_pad = [0u8; 16];
        ad_pad[..15].copy_from_slice(&ad);
        ad_pad[15] = 0x01;
        let ad0 = u64::from_le_bytes(ad_pad[0..8].try_into().unwrap());
        let ad1 = u64::from_le_bytes(ad_pad[8..16].try_into().unwrap());
        let t0 = u64::from_le_bytes(pkt.tag[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(pkt.tag[8..16].try_into().unwrap());

        let mut st = [0u64; 5];

        for p in 0..SOURCE_STRIDE {
            let row_idx = s * SOURCE_STRIDE + p;
            let row = &mut values[row_idx * ASCON_NUM_COLS..(row_idx + 1) * ASCON_NUM_COLS];

            let is_final_sum = s == COHORT_SIZE - 1 && p == 36;
            let step_msg = p == 35 || is_final_sum;
            let msg_absorb = if p == 35 {
                reading
            } else if is_final_sum {
                sum_acc
            } else {
                0
            };

            row[COL_IS_ACTIVE] = Val::ONE;
            row[COL_IS_FINAL_SUM] = Val::from_u64(is_final_sum as u64);
            row[COL_SOURCE_IDX] = Val::from_u64(s as u64);
            row[COL_CUR_READING] = Val::from_u64(reading);
            row[COL_SUM_ACC] = Val::from_u64(sum_acc);
            row[COL_ACTIVE_P22] = Val::from_u64((p == 22) as u64);
            row[COL_STEP_MSG] = Val::from_u64(step_msg as u64);
            row[COL_MSG_ABSORB] = Val::from_u64(msg_absorb);
            row[COL_PHASE + p] = Val::ONE;

            if p == 1 {
                st = [ASCON_AEAD128_IV, k0, k1, n0, n1];
            }

            row[COL_BPOW0] = bp0[0];
            row[COL_BPOW0 + 1] = bp0[1];
            row[COL_BPOW1] = bp1[0];
            row[COL_BPOW1 + 1] = bp1[1];
            row[COL_RLC0] = rlc0[0];
            row[COL_RLC0 + 1] = rlc0[1];
            row[COL_RLC1] = rlc1[0];
            row[COL_RLC1 + 1] = rlc1[1];

            for w in 0..5 {
                write_u64_bits(row, COL_X + w * 64, st[w]);
            }
            write_u64_bits(row, COL_K, k0);
            write_u64_bits(row, COL_K + 64, k1);

            let rc_opt = phase_round_constant(p);
            fill_ascon_round_intermediates(row, st, rc_opt.unwrap_or(0), rc_opt.is_some());

            // Shared Poseidon2-8 gadget
            row[COL_MSG_STATE..COL_MSG_STATE + 8].copy_from_slice(&msg_state);
            let p2_in = if p == 0 {
                [
                    Val::from_u64(k0 & 0xffff_ffff),
                    Val::from_u64(k0 >> 32),
                    Val::from_u64(k1 & 0xffff_ffff),
                    Val::from_u64(k1 >> 32),
                    Val::from_u64(s as u64),
                    epoch_val,
                    dep_lo,
                    dep_hi_dom,
                ]
            } else {
                let mut mi = msg_state;
                mi[0] += Val::from_u64(msg_absorb);
                mi
            };
            row[COL_P2_IN..COL_P2_IN + 8].copy_from_slice(&p2_in);
            let p2_out = fill_poseidon2_w8_aux(
                p2_in,
                &mut row[COL_P2_AUX..COL_P2_AUX + POSEIDON2_W8_AUX_COLS],
            );
            if step_msg {
                msg_state = p2_out;
            }

            let mut abs_lin = Val::ZERO;
            match p {
                0 => {
                    abs_lin = p2_out[0] + p2_out[1] * limb_mix;
                }
                1 => {
                    abs_lin = combine_4_u32_val(
                        [n0 & 0xffff_ffff, n0 >> 32, n1 & 0xffff_ffff, n1 >> 32],
                        limb_mix,
                    );
                }
                13 => {
                    write_u64_bits(row, COL_AUX0, ad0);
                    write_u64_bits(row, COL_AUX1, ad1);
                    // Carries for 2-input XOR: a + b = (a ^ b) + 2 * (a & b)
                    write_u64_bits(row, COL_CARRY, st[0] & ad0);
                    write_u64_bits(row, COL_CARRY + 64, st[1] & ad1);
                    write_u64_bits(row, COL_CARRY + 192, st[3] & k0);
                    write_u64_bits(row, COL_CARRY + 256, st[4] & k1);
                    abs_lin = combine_4_u32_val(
                        [ad0 & 0xffff_ffff, ad0 >> 32, ad1 & 0xffff_ffff, ad1 >> 32],
                        limb_mix,
                    );
                }
                22 => {
                    write_u64_bits(row, COL_AUX0, reading);
                    write_u64_bits(row, COL_CARRY, st[0] & reading);
                    write_u64_bits(row, COL_CARRY + 128, st[2] & k0);
                    write_u64_bits(row, COL_CARRY + 192, st[3] & k1);
                    abs_lin = combine_4_u32_val(
                        [pkt.ct_word & 0xffff_ffff, pkt.ct_word >> 32, s as u64, 0],
                        limb_mix,
                    );
                }
                35 => {
                    write_u64_bits(row, COL_AUX0, t0);
                    write_u64_bits(row, COL_AUX1, t1);
                    write_u64_bits(row, COL_CARRY + 192, st[3] & k0);
                    write_u64_bits(row, COL_CARRY + 256, st[4] & k1);
                    abs_lin = combine_4_u32_val(
                        [t0 & 0xffff_ffff, t0 >> 32, t1 & 0xffff_ffff, t1 >> 32],
                        limb_mix,
                    );
                }
                _ => {}
            }
            row[COL_ABSORB_LIN] = abs_lin;

            if let Some(rc_val) = rc_opt {
                ascon_round(&mut st, rc_val);
            } else if p == 13 {
                st[0] ^= ad0;
                st[1] ^= ad1;
                st[3] ^= k0;
                st[4] ^= k1;
            } else if p == 22 {
                debug_assert_eq!(st[0] ^ reading, pkt.ct_word);
                st[0] = pkt.ct_word;
                st[1] ^= 0x01;
                st[2] ^= k0;
                st[3] ^= k1;
                st[4] ^= 1u64 << 63;
                sum_acc += reading;
            }

            rlc0[0] += abs_lin * bp0[0];
            rlc0[1] += abs_lin * bp0[1];
            rlc1[0] += abs_lin * bp1[0];
            rlc1[1] += abs_lin * bp1[1];
            bp0 = ext2_mul_val(bp0, betas[0]);
            bp1 = ext2_mul_val(bp1, betas[1]);
        }
    }

    // Idle padding rows 8,000..8,192
    let mut idle_st = [0u64; 5];
    for row_idx in ACTIVE_ROWS..ASCON_TRACE_HEIGHT {
        let p = row_idx % SOURCE_STRIDE;
        let row = &mut values[row_idx * ASCON_NUM_COLS..(row_idx + 1) * ASCON_NUM_COLS];
        row[COL_IS_ACTIVE] = Val::ZERO;
        row[COL_IS_FINAL_SUM] = Val::ZERO;
        row[COL_SOURCE_IDX] = Val::from_u64(COHORT_SIZE as u64);
        row[COL_CUR_READING] = Val::ZERO;
        row[COL_SUM_ACC] = Val::from_u64(sum_acc);
        row[COL_ACTIVE_P22] = Val::ZERO;
        row[COL_STEP_MSG] = Val::ZERO;
        row[COL_MSG_ABSORB] = Val::ZERO;
        row[COL_PHASE + p] = Val::ONE;
        row[COL_BPOW0] = bp0[0];
        row[COL_BPOW0 + 1] = bp0[1];
        row[COL_BPOW1] = bp1[0];
        row[COL_BPOW1 + 1] = bp1[1];
        row[COL_RLC0] = rlc0[0];
        row[COL_RLC0 + 1] = rlc0[1];
        row[COL_RLC1] = rlc1[0];
        row[COL_RLC1 + 1] = rlc1[1];

        if p == 1 {
            idle_st = [ASCON_AEAD128_IV, 0, 0, 0, 0];
        }
        for w in 0..5 {
            write_u64_bits(row, COL_X + w * 64, idle_st[w]);
        }
        if p == 35 {
            write_u64_bits(row, COL_AUX0, idle_st[3]);
            write_u64_bits(row, COL_AUX1, idle_st[4]);
        }
        let rc_opt = phase_round_constant(p);
        fill_ascon_round_intermediates(row, idle_st, rc_opt.unwrap_or(0), rc_opt.is_some());

        row[COL_MSG_STATE..COL_MSG_STATE + 8].copy_from_slice(&msg_state);
        let p2_in = if p == 0 {
            [
                Val::ZERO,
                Val::ZERO,
                Val::ZERO,
                Val::ZERO,
                Val::from_u64(COHORT_SIZE as u64),
                epoch_val,
                dep_lo,
                dep_hi_dom,
            ]
        } else {
            msg_state
        };
        row[COL_P2_IN..COL_P2_IN + 8].copy_from_slice(&p2_in);
        let _ = fill_poseidon2_w8_aux(
            p2_in,
            &mut row[COL_P2_AUX..COL_P2_AUX + POSEIDON2_W8_AUX_COLS],
        );

        if let Some(rc_val) = rc_opt {
            ascon_round(&mut idle_st, rc_val);
        } else if p == 22 {
            idle_st[1] ^= 0x01;
            idle_st[4] ^= 1u64 << 63;
        }
        bp0 = ext2_mul_val(bp0, betas[0]);
        bp1 = ext2_mul_val(bp1, betas[1]);
    }

    debug_assert_eq!(rlc0, exp_rlc0);
    debug_assert_eq!(rlc1, exp_rlc1);

    let pis = vec![
        dep_lo,
        dep_hi_dom,
        epoch_val,
        betas[0][0],
        betas[0][1],
        betas[1][0],
        betas[1][1],
        limb_mix,
        exp_rlc0[0],
        exp_rlc0[1],
        exp_rlc1[0],
        exp_rlc1[1],
        msg_state[0],
        msg_state[1],
        msg_state[2],
        msg_state[3],
    ];

    let trace = RowMajorMatrix::new(values, ASCON_NUM_COLS);
    let config = make_stark_config(level);
    let proof: Proof<MeshStarkConfig> = prove(&config, &AsconBatchAir, trace, &pis);
    let stark_proof_bytes = bincode::serialize(&proof)?;

    Ok(AsconBatchProof {
        security_level: level,
        h_msg: [
            msg_state[0].as_canonical_u64(),
            msg_state[1].as_canonical_u64(),
            msg_state[2].as_canonical_u64(),
            msg_state[3].as_canonical_u64(),
        ],
        stark_proof_bytes,
    })
}

pub fn verify_ascon_batch(
    roster: &SourceRoster,
    batch: &CohortBatch,
    proof: &AsconBatchProof,
) -> anyhow::Result<()> {
    anyhow::ensure!(roster.sources.len() == COHORT_SIZE, "roster size != 200");
    anyhow::ensure!(batch.packets.len() == COHORT_SIZE, "batch size != 200");
    anyhow::ensure!(batch.deployment_tag == roster.deployment_tag, "deployment_tag mismatch");
    anyhow::ensure!(batch.epoch == roster.epoch, "epoch mismatch");

    for (s, (pub_src, pkt)) in roster.sources.iter().zip(batch.packets.iter()).enumerate() {
        anyhow::ensure!(
            pkt.source_id == s as u32 && pub_src.source_id == s as u32,
            "source_id order mismatch at {s}"
        );
        anyhow::ensure!(
            pkt.epoch == batch.epoch && pkt.counter == batch.counter,
            "packet epoch/counter mismatch at {s}"
        );
        anyhow::ensure!(
            pkt.verify_signature(batch.deployment_tag, &pub_src.verifying_key),
            "invalid device signature at source {s}"
        );
    }

    let (betas, limb_mix) = derive_ascon_challenges(roster, batch);
    let (exp_rlc0, exp_rlc1) = compute_expected_packet_rlc(roster, batch, betas, limb_mix);

    let pis = vec![
        Val::from_u64(batch.deployment_tag & 0xffff_ffff),
        Val::from_u64((batch.deployment_tag >> 32) ^ POSEIDON2_KEYTAG_DOMAIN),
        Val::from_u64(batch.epoch as u64),
        betas[0][0],
        betas[0][1],
        betas[1][0],
        betas[1][1],
        limb_mix,
        exp_rlc0[0],
        exp_rlc0[1],
        exp_rlc1[0],
        exp_rlc1[1],
        Val::from_u64(proof.h_msg[0]),
        Val::from_u64(proof.h_msg[1]),
        Val::from_u64(proof.h_msg[2]),
        Val::from_u64(proof.h_msg[3]),
    ];

    let stark_proof: Proof<MeshStarkConfig> = bincode::deserialize(&proof.stark_proof_bytes)?;
    let config = make_stark_config(proof.security_level);
    verify(&config, &AsconBatchAir, &stark_proof, &pis)
        .map_err(|e| anyhow::anyhow!("AsconBatchAir STARK verification failed: {e:?}"))?;

    Ok(())
}
