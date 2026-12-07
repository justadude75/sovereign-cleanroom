//! Bounded diagnostic: hiding WHIR commitment/opening bytes and detached verification.
//! This is one random multilinear polynomial, NOT the Mesh exact-Ascon relation.
use std::time::Instant;
use p3_challenger::DuplexChallenger;
use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_whir::fiat_shamir::domain_separator::DomainSeparator;
use p3_whir::parameters::{FoldingFactor, ProtocolParameters, SecurityAssumption};
use p3_whir::pcs::zk::{HidingWhirPcs, ZkParameters, ZkWhirConfig};
use rand::SeedableRng;
use rand::rngs::{SmallRng, StdRng};

type F = KoalaBear;
type EF = BinomialExtensionField<F, 4>;
type Poseidon16 = Poseidon2KoalaBear<16>;
type Poseidon24 = Poseidon2KoalaBear<24>;
type MerkleHash = PaddingFreeSponge<Poseidon24, 24, 16, 8>;
type MerkleCompress = TruncatedPermutation<Poseidon16, 2, 8, 16>;
type Challenger = DuplexChallenger<F, Poseidon16, 16, 8>;
type PackedF = <F as Field>::Packing;
type Mmcs = MerkleTreeMmcs<PackedF, PackedF, MerkleHash, MerkleCompress, 2, 8>;
type Dft = Radix2DFTSmallBatch<F>;
type Pcs = HidingWhirPcs<EF, F, Dft, Mmcs, Challenger, StdRng>;

fn mmcs() -> Mmcs {
    let mut rng = SmallRng::seed_from_u64(1);
    let p16 = Poseidon16::new_from_rng_128(&mut rng);
    let p24 = Poseidon24::new_from_rng_128(&mut rng);
    Mmcs::new(MerkleHash::new(p24), MerkleCompress::new(p16), 0)
}
fn challenger() -> Challenger {
    let mut rng = SmallRng::seed_from_u64(2);
    Challenger::new(Poseidon16::new_from_rng_128(&mut rng))
}
fn separated(pcs: &Pcs) -> Challenger {
    let mut ch = challenger();
    let mut sep = DomainSeparator::new(vec![]);
    pcs.add_domain_separator::<8>(&mut sep);
    sep.observe_domain_separator(&mut ch);
    ch
}
fn main() {
    let nvars: usize = std::env::args().nth(1).expect("nvars required")
        .parse().expect("nvars integer");
    assert!((12..=20).contains(&nvars), "bounded nvars");
    let params = ProtocolParameters {
        security_level: 128,
        pow_bits: 22,
        round_log_inv_rates: Vec::new(),
        folding_factor: FoldingFactor::Constant(4),
        soundness_type: SecurityAssumption::UniqueDecoding,
        starting_log_inv_rate: 2,
    };
    let config = ZkWhirConfig::<EF, F, Challenger>::new(
        nvars, params, ZkParameters { ell_zk: 16, mask_log_inv_rate: 5 }
    ).expect("valid hiding configuration");
    assert!(config.check_pow_bits(), "inadequate PoW schedule");
    let security = config.hiding_base_case_security_report();
    let pcs = Pcs::new(config, Dft::default(), mmcs(), StdRng::seed_from_u64(4));
    let mut rng = SmallRng::seed_from_u64(3);
    let witness = Poly::<F>::rand(&mut rng, nvars);
    let point = Point::<EF>::rand(&mut rng, nvars);
    let wrong_point = Point::<EF>::rand(&mut rng, nvars);
    let mut pch = separated(&pcs);
    let start = Instant::now();
    let (commitment, data) = pcs.commit(witness, &mut pch);
    let commit_ms = start.elapsed().as_millis();
    let start = Instant::now();
    let proof = pcs.open(data, vec![point.clone()], &mut pch);
    let open_ms = start.elapsed().as_millis();
    let proof_bytes = postcard::to_allocvec(&proof).expect("serialize proof").len();
    let commitment_bytes = postcard::to_allocvec(&commitment)
        .expect("serialize commitment").len();
    let mut vch = separated(&pcs);
    let start = Instant::now();
    pcs.verify(&commitment, &proof, &mut vch, vec![point])
        .expect("honest proof verifies");
    let verify_ms = start.elapsed().as_millis();
    let mut wrong_ch = separated(&pcs);
    assert!(pcs.verify(&commitment, &proof, &mut wrong_ch,
                       vec![wrong_point]).is_err(), "changed point must refuse");
    println!("nvars={nvars} security_bits=128 assumption=UniqueDecoding hiding=true proof_bytes={proof_bytes} commitment_bytes={commitment_bytes} commit_ms={commit_ms} open_ms={open_ms} verify_ms={verify_ms} changed_point_refused=true security_report={security:?}");
}

