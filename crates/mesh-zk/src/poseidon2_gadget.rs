//! Exact in-AIR Poseidon2-Goldilocks-8 & Poseidon2-Goldilocks-12 sponge gadgets (max degree 3!).
//!
//! Uses the exact official Grain LFSR round constants and linear layers from `p3-goldilocks`
//! so native `default_goldilocks_poseidon2_{8,12}()` and AIR constraints agree bit-for-bit.

use p3_air::AirBuilder;
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::{
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_12_INTERNAL,
    GenericPoseidon2LinearLayersGoldilocks, Goldilocks, default_goldilocks_poseidon2_8,
    default_goldilocks_poseidon2_12,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;

pub const POSEIDON2_W8: usize = 8;
pub const NUM_SBOXES_W8: usize = 4 * 8 + 22 + 4 * 8; // 86
pub const POSEIDON2_W8_AUX_COLS: usize = NUM_SBOXES_W8 * 2; // 172

pub const POSEIDON2_W12: usize = 12;
pub const NUM_SBOXES_W12: usize = 4 * 12 + 22 + 4 * 12; // 118
pub const POSEIDON2_W12_AUX_COLS: usize = NUM_SBOXES_W12 * 2; // 236

pub const DOMAIN_H_MSG: u64 = 0x534d_4553_484d_5347; // "SMESHMSG"
pub const DOMAIN_H_WIT: u64 = 0x534d_4553_4857_4954; // "SMESHWIT"

#[inline]
pub fn poseidon2_w8_permute(state: &mut [Goldilocks; 8]) {
    default_goldilocks_poseidon2_8().permute_mut(state);
}

#[inline]
pub fn poseidon2_w12_permute(state: &mut [Goldilocks; 12]) {
    default_goldilocks_poseidon2_12().permute_mut(state);
}

/// Canonical salted 256-bit hiding commitment `H_msg` over `m[0..=200]`
/// (shared identically between `AsconBatchAir` and `GrecoRlweAir`).
pub fn compute_h_msg(salt: [Goldilocks; 4], m_201: &[u64]) -> [Goldilocks; 4] {
    assert_eq!(m_201.len(), 201);
    let mut state = [
        salt[0],
        salt[1],
        salt[2],
        salt[3],
        Goldilocks::from_u64(DOMAIN_H_MSG),
        Goldilocks::ZERO,
        Goldilocks::ZERO,
        Goldilocks::ZERO,
    ];
    for &v in m_201 {
        state[0] += Goldilocks::from_u64(v);
        poseidon2_w8_permute(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}

pub fn fill_poseidon2_w8_aux(
    input: [Goldilocks; 8],
    aux_out: &mut [Goldilocks],
) -> [Goldilocks; 8] {
    debug_assert_eq!(aux_out.len(), POSEIDON2_W8_AUX_COLS);
    let mut state = input;
    GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    let mut idx = 0usize;
    let mut sbox = |x: Goldilocks, aux: &mut [Goldilocks]| -> Goldilocks {
        let x3 = x * x * x;
        let x7 = x3 * x3 * x;
        aux[idx] = x3;
        aux[idx + 1] = x7;
        idx += 2;
        x7
    };
    for r in 0..4 {
        for j in 0..8 {
            let x = state[j] + GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL[r][j];
            state[j] = sbox(x, aux_out);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    for r in 0..22 {
        let x = state[0] + GOLDILOCKS_POSEIDON2_RC_8_INTERNAL[r];
        state[0] = sbox(x, aux_out);
        GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(&mut state);
    }
    for r in 0..4 {
        for j in 0..8 {
            let x = state[j] + GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL[r][j];
            state[j] = sbox(x, aux_out);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    debug_assert_eq!(idx, POSEIDON2_W8_AUX_COLS);
    state
}

pub fn eval_poseidon2_w8_air<AB: AirBuilder<F = Goldilocks>>(
    builder: &mut AB,
    input: [AB::Expr; 8],
    aux: &[AB::Var],
) -> [AB::Expr; 8] {
    debug_assert_eq!(aux.len(), POSEIDON2_W8_AUX_COLS);
    let mut state = input;
    GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    let mut idx = 0usize;
    let mut sbox = |builder: &mut AB, x: AB::Expr| -> AB::Expr {
        let x3: AB::Expr = aux[idx].clone().into();
        let x7: AB::Expr = aux[idx + 1].clone().into();
        idx += 2;
        builder.assert_zero(x.clone() * x.clone() * x.clone() - x3.clone());
        builder.assert_zero(x3.clone() * x3 * x - x7.clone());
        x7
    };
    for r in 0..4 {
        for j in 0..8 {
            let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL[r][j]);
            let x = state[j].clone() + rc;
            state[j] = sbox(builder, x);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    for r in 0..22 {
        let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_8_INTERNAL[r]);
        let x = state[0].clone() + rc;
        state[0] = sbox(builder, x);
        GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(&mut state);
    }
    for r in 0..4 {
        for j in 0..8 {
            let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL[r][j]);
            let x = state[j].clone() + rc;
            state[j] = sbox(builder, x);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    debug_assert_eq!(idx, POSEIDON2_W8_AUX_COLS);
    state
}

pub fn fill_poseidon2_w12_aux(
    input: [Goldilocks; 12],
    aux_out: &mut [Goldilocks],
) -> [Goldilocks; 12] {
    debug_assert_eq!(aux_out.len(), POSEIDON2_W12_AUX_COLS);
    let mut state = input;
    GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    let mut idx = 0usize;
    let mut sbox = |x: Goldilocks, aux: &mut [Goldilocks]| -> Goldilocks {
        let x3 = x * x * x;
        let x7 = x3 * x3 * x;
        aux[idx] = x3;
        aux[idx + 1] = x7;
        idx += 2;
        x7
    };
    for r in 0..4 {
        for j in 0..12 {
            let x = state[j] + GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL[r][j];
            state[j] = sbox(x, aux_out);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    for r in 0..22 {
        let x = state[0] + GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[r];
        state[0] = sbox(x, aux_out);
        GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(&mut state);
    }
    for r in 0..4 {
        for j in 0..12 {
            let x = state[j] + GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL[r][j];
            state[j] = sbox(x, aux_out);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    debug_assert_eq!(idx, POSEIDON2_W12_AUX_COLS);
    state
}

pub fn eval_poseidon2_w12_air<AB: AirBuilder<F = Goldilocks>>(
    builder: &mut AB,
    input: [AB::Expr; 12],
    aux: &[AB::Var],
) -> [AB::Expr; 12] {
    debug_assert_eq!(aux.len(), POSEIDON2_W12_AUX_COLS);
    let mut state = input;
    GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    let mut idx = 0usize;
    let mut sbox = |builder: &mut AB, x: AB::Expr| -> AB::Expr {
        let x3: AB::Expr = aux[idx].clone().into();
        let x7: AB::Expr = aux[idx + 1].clone().into();
        idx += 2;
        builder.assert_zero(x.clone() * x.clone() * x.clone() - x3.clone());
        builder.assert_zero(x3.clone() * x3 * x - x7.clone());
        x7
    };
    for r in 0..4 {
        for j in 0..12 {
            let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL[r][j]);
            let x = state[j].clone() + rc;
            state[j] = sbox(builder, x);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    for r in 0..22 {
        let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_12_INTERNAL[r]);
        let x = state[0].clone() + rc;
        state[0] = sbox(builder, x);
        GenericPoseidon2LinearLayersGoldilocks::internal_linear_layer(&mut state);
    }
    for r in 0..4 {
        for j in 0..12 {
            let rc = AB::Expr::from(GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL[r][j]);
            let x = state[j].clone() + rc;
            state[j] = sbox(builder, x);
        }
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut state);
    }
    debug_assert_eq!(idx, POSEIDON2_W12_AUX_COLS);
    state
}
