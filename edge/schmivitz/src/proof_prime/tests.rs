use super::Proof;
use fancy_traits::{Circuit, FancyArithmetic, FancyConstant, FancyZeroKnowledge};
use merlin::Transcript;
use rand::SeedableRng;
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field::{FiniteRing, PrimeFiniteField};
use swanky_field_ff_primes::{F32p, F64p, F127p, F128p, Frs127p, Frs256p as F256p};
use swanky_field_fft::FieldForFFT;
use swanky_rng::Aes128Rng;

struct Arithmetic<F> {
    expected: F,
    square_first_input: bool,
}

impl<F: PrimeFiniteField, B> Circuit<B> for Arithmetic<F>
where
    B: FancyArithmetic<F> + FancyConstant<F> + FancyZeroKnowledge<F>,
{
    type Input = ();
    type Output = ();

    fn execute(&self, backend: &mut B, _: (), channel: &mut Channel) -> Result<()> {
        let a = backend.witness(channel)?;
        let b = backend.witness(channel)?;
        let product = if self.square_first_input {
            backend.mul(&a, &a, channel)?
        } else {
            backend.mul(&a, &b, channel)?
        };
        let sum = backend.add(&product, &a);
        let difference = backend.sub(&sum, &b);
        let shifted = backend.addc(&difference, F::try_from(7).unwrap_or_default());
        let scaled = backend.mulc(&shifted, F::try_from(3).unwrap_or_default());
        let negative = backend.negate(&scaled);
        let expected = backend.constant(self.expected);
        let zero = backend.add(&negative, &expected);
        backend.assert_zero(&zero, channel)
    }
}

fn field<F: PrimeFiniteField>(value: u128) -> F {
    F::try_from(value).unwrap_or_else(|_| panic!("test value fits the field"))
}

fn transcript() -> Transcript {
    Transcript::new(b"prime arithmetic circuit test")
}

fn rng() -> Aes128Rng {
    Aes128Rng::from_seed([42u8; 16].into())
}

fn circuit<F: PrimeFiniteField>() -> Arithmetic<F> {
    Arithmetic {
        expected: field(60),
        square_first_input: false,
    }
}

fn round_trip<F: PrimeFiniteField + FieldForFFT<2>>() -> Result<()> {
    let circuit = circuit::<F>();
    let mut prover_transcript = transcript();
    let proof = Proof::prove(
        &circuit,
        &[field(3), field(5)],
        &mut prover_transcript,
        &mut rng(),
    )?;
    let mut verifier_transcript = transcript();
    proof.verify(&circuit, &mut verifier_transcript)?;
    let mut prover_state = [0u8; 32];
    let mut verifier_state = [0u8; 32];
    prover_transcript.challenge_bytes(b"subsequent protocol", &mut prover_state);
    verifier_transcript.challenge_bytes(b"subsequent protocol", &mut verifier_state);
    assert_eq!(prover_state, verifier_state);
    Ok(())
}

#[test]
fn arithmetic_circuit_with_f32p() -> Result<()> {
    round_trip::<F32p>()
}

#[test]
fn arithmetic_circuit_with_f64p() -> Result<()> {
    round_trip::<F64p>()
}

#[test]
fn arithmetic_circuit_with_f128p() -> Result<()> {
    round_trip::<F128p>()
}

#[test]
fn arithmetic_circuit_with_f256p() -> Result<()> {
    round_trip::<F256p>()
}

#[test]
fn arithmetic_circuit_with_127_bit_field() -> Result<()> {
    round_trip::<Frs127p>()
}

#[test]
fn negative_field_values() -> Result<()> {
    let circuit = Arithmetic::<F128p> {
        expected: -field::<F128p>(48),
        square_first_input: false,
    };
    let proof = Proof::prove(
        &circuit,
        &[-field::<F128p>(3), field(5)],
        &mut transcript(),
        &mut rng(),
    )?;
    proof.verify(&circuit, &mut transcript())
}

struct Product<F> {
    arity: usize,
    expected: F,
}

impl<F: PrimeFiniteField, B> Circuit<B> for Product<F>
where
    B: FancyArithmetic<F> + FancyConstant<F> + FancyZeroKnowledge<F>,
{
    type Input = ();
    type Output = ();

    fn execute(&self, backend: &mut B, _: (), channel: &mut Channel) -> Result<()> {
        let mut product = backend.constant(F::ONE);
        for _ in 0..self.arity {
            let input = backend.witness(channel)?;
            product = backend.mul(&product, &input, channel)?;
        }
        let zero = backend.addc(&product, -self.expected);
        backend.assert_zero(&zero, channel)
    }
}

#[test]
fn witness_packing_crosses_rows_and_mask_boundaries() -> Result<()> {
    for arity in [0, 1, 4, 5, 8, 9, 17] {
        let inputs: Vec<F128p> = (1..=arity).map(|i| field(i as u128)).collect();
        let expected = inputs.iter().copied().product();
        let circuit = Product { arity, expected };
        let proof = Proof::prove(&circuit, &inputs, &mut transcript(), &mut rng())?;
        proof.verify(&circuit, &mut transcript())?;
    }
    Ok(())
}

#[test]
fn invalid_private_input_is_rejected() {
    let circuit = circuit::<F128p>();
    for inputs in [
        vec![field(3)],
        vec![field(3), field(5), field(7)],
        vec![field(4), field(5)],
    ] {
        assert!(Proof::prove(&circuit, &inputs, &mut transcript(), &mut rng()).is_err());
    }
}

#[test]
fn forged_incorrect_multiplication_is_rejected_by_the_constraint_check() -> Result<()> {
    let circuit = circuit::<F128p>();
    let inputs = [field(3), field(5)];
    let mut prepared = super::ProverPreparer::new(Some(&inputs)).execute(&circuit)?;
    // Bypass clear preparation as a malicious prover could: claim 3 * 5 = 16.
    prepared.witness[2] = field(16);
    let proof = Proof::prove_prepared(&circuit, prepared, &mut transcript(), &mut rng())?;
    let error = proof.verify(&circuit, &mut transcript()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Invalid prime circuit constraint proof")
    );
    Ok(())
}

#[test]
fn forged_nonzero_assertion_is_rejected_by_the_constraint_check() -> Result<()> {
    let circuit = Arithmetic::<F128p> {
        expected: field(61),
        square_first_input: false,
    };
    // Structural preparation does not check private values. Supply a genuine
    // multiplication witness but a false public output, bypassing the clear
    // prover's assert-zero check.
    let mut prepared = super::ProverPreparer::new(None).execute(&circuit)?;
    prepared.witness = vec![field(3), field(5), field(15)];
    let proof = Proof::prove_prepared(&circuit, prepared, &mut transcript(), &mut rng())?;
    let error = proof.verify(&circuit, &mut transcript()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Invalid prime circuit constraint proof")
    );
    Ok(())
}

#[test]
fn unsupported_prime_field_is_rejected() {
    assert!(
        Proof::<F127p>::prove(
            &circuit(),
            &[field(3), field(5)],
            &mut transcript(),
            &mut rng(),
        )
        .is_err()
    );
}

#[test]
fn different_statement_or_transcript_is_rejected() -> Result<()> {
    let circuit = circuit::<F128p>();
    let proof = Proof::prove(
        &circuit,
        &[field(3), field(5)],
        &mut transcript(),
        &mut rng(),
    )?;
    let changed = Arithmetic {
        expected: field(61),
        square_first_input: false,
    };
    assert!(proof.verify(&changed, &mut transcript()).is_err());
    assert!(
        proof
            .verify(&circuit, &mut Transcript::new(b"another context"))
            .is_err()
    );
    Ok(())
}

#[test]
fn wire_topology_is_bound_even_when_both_circuits_are_satisfied() -> Result<()> {
    let circuit = Arithmetic::<F128p> {
        expected: field(48),
        square_first_input: false,
    };
    let proof = Proof::prove(
        &circuit,
        &[field(3), field(3)],
        &mut transcript(),
        &mut rng(),
    )?;
    proof.verify(&circuit, &mut transcript())?;
    let rewired = Arithmetic {
        expected: field(48),
        square_first_input: true,
    };
    assert!(proof.verify(&rewired, &mut transcript()).is_err());
    Ok(())
}

struct DefaultWireCircuit {
    use_input: bool,
}

impl<B: FancyArithmetic<F128p> + FancyZeroKnowledge<F128p>> Circuit<B> for DefaultWireCircuit {
    type Input = ();
    type Output = ();

    fn execute(&self, backend: &mut B, _: (), channel: &mut Channel) -> Result<()> {
        let input = backend.witness(channel)?;
        let wire = if self.use_input {
            input
        } else {
            B::Item::default()
        };
        let output = backend.mulc(&wire, F128p::ONE);
        backend.assert_zero(&output, channel)
    }
}

#[test]
fn default_zero_wire_has_a_distinct_topology_identifier() -> Result<()> {
    let circuit = DefaultWireCircuit { use_input: false };
    let proof = Proof::prove(&circuit, &[F128p::ZERO], &mut transcript(), &mut rng())?;
    proof.verify(&circuit, &mut transcript())?;
    assert!(
        proof
            .verify(&DefaultWireCircuit { use_input: true }, &mut transcript(),)
            .is_err()
    );
    Ok(())
}

#[test]
fn tampered_proof_messages_are_rejected() -> Result<()> {
    type Mutation = (&'static str, fn(&mut Proof<F128p>));
    let circuit = circuit::<F128p>();
    let proof = Proof::prove(
        &circuit,
        &[field(3), field(5)],
        &mut transcript(),
        &mut rng(),
    )?;
    let mutations: &[Mutation] = &[
        ("degree zero", |p| p.degree_0_commitment += F128p::ONE),
        ("degree one", |p| p.degree_1_commitment += F128p::ONE),
        ("witness", |p| p.witness_commitment[0] += F128p::ONE),
        ("corrections", |p| p.vole.corrections[0] += F128p::ONE),
        ("consistency values", |p| {
            p.vole.consistency_values[0] += F128p::ONE
        }),
        ("consistency hash", |p| p.vole.consistency_hash.0[0] ^= 1),
        ("linear form", |p| p.vole.evaluations[0] += F128p::ONE),
        ("linear form hash", |p| p.vole.evaluation_hash.0[0] ^= 1),
        ("IV", |p| p.vole.iv[0] ^= 1),
        ("commitment", |p| p.vole.commitment[0] ^= 1),
        ("tree key", |p| p.vole.trees[0].0[0][0] ^= 1),
        ("leaf commitment", |p| p.vole.trees[0].1[0] ^= 1),
    ];
    for (name, mutate) in mutations {
        let mut changed = proof.clone();
        mutate(&mut changed);
        assert!(
            changed.verify(&circuit, &mut transcript()).is_err(),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn malformed_proof_lengths_are_rejected_without_panicking() -> Result<()> {
    type Mutation = (&'static str, fn(&mut Proof<F128p>));
    let circuit = circuit::<F128p>();
    let proof = Proof::prove(
        &circuit,
        &[field(3), field(5)],
        &mut transcript(),
        &mut rng(),
    )?;
    let mutations: &[Mutation] = &[
        ("short witness", |p| {
            p.witness_commitment.pop();
        }),
        ("long witness", |p| p.witness_commitment.push(F128p::ZERO)),
        ("short corrections", |p| {
            p.vole.corrections.pop();
        }),
        ("long corrections", |p| p.vole.corrections.push(F128p::ZERO)),
        ("short consistency", |p| {
            p.vole.consistency_values.pop();
        }),
        ("long consistency", |p| {
            p.vole.consistency_values.push(F128p::ZERO)
        }),
        ("short evaluations", |p| {
            p.vole.evaluations.pop();
        }),
        ("long evaluations", |p| p.vole.evaluations.push(F128p::ZERO)),
        ("missing tree", |p| {
            p.vole.trees.pop();
        }),
        ("extra tree", |p| p.vole.trees.push(p.vole.trees[0].clone())),
        ("missing sibling", |p| {
            p.vole.trees[0].0.pop();
        }),
        ("extra sibling", |p| p.vole.trees[0].0.push([0; 16])),
    ];
    for (name, mutate) in mutations {
        let mut changed = proof.clone();
        mutate(&mut changed);
        assert!(
            changed.verify(&circuit, &mut transcript()).is_err(),
            "{name}"
        );
    }
    Ok(())
}
