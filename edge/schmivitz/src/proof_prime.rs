//! Degree-two arithmetic circuit proofs over prime fields.
//!
//! This is a parallel path to [`crate::proof`]: the clear preparer collects an
//! extended witness, the prover traverser builds constraint polynomials, and
//! the verifier traverser evaluates those polynomials at the VOLE challenge.
//!
//! The prime subspace VOLE commits to polynomials `r + u X`. A witness
//! correction `d = w - u` changes their openings to `r + w X`. Multiplication
//! constraints use `(r_a + a X)(r_b + b X) - X(r_c + c X)`; assert-zero
//! constraints use `X(r + w X)`. Their quadratic coefficients vanish for a
//! satisfying witness. One additional VOLE masks the two aggregated
//! coefficients before the linear-form challenge is sampled.
//!
//! Circuit topology, public constants, and proof messages are bound to the
//! caller's Merlin transcript. Ordinary arithmetic gates are supported here;
//! the binary higher-degree and Sieve IR interfaces are separate paths.
//!
//! The transcript order is: VOLE commitment and consistency challenge,
//! consistency response and witness correction, independent constraint
//! weights, masked constraint coefficients, the field-valued linear-form
//! challenge, and finally the small-domain tree-opening challenges. Both
//! VOLE consistency and linear-form hashes are checked at runtime.
//!
//! Circuits implement [`fancy_traits::Circuit`] over backends supporting
//! [`fancy_traits::FancyArithmetic`], [`fancy_traits::FancyConstant`], and
//! [`fancy_traits::FancyZeroKnowledge`]. The `prime_arithmetic` example proves
//! knowledge of inputs satisfying `3(xy + 7) = 66` over `Frs256p`.

use fancy_traits::Circuit;
use merlin::Transcript as MerlinTranscript;
use rand::CryptoRng;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field::PrimeFiniteField;
use swanky_field_fft::FieldForFFT;

pub mod prover_preparer;
pub mod prover_traverser;
pub mod verifier_traverser;

mod trace;
mod transcript;
mod vole;

use prover_preparer::{Prepared, ProverPreparer};
use prover_traverser::ProverTraverser;
use transcript::Transcript;
use verifier_traverser::VerifierTraverser;

/// A prime-field arithmetic circuit proof backed by prime subspace VOLEs.
///
/// `F` must support the sixteen-point Reed–Solomon code used by the prime
/// implementation. For example, use [`swanky_field_ff_primes::F128p`] or
/// [`swanky_field_ff_primes::Frs256p`].
///
/// The algebraic checks take place in `F`, so their soundness depends on its
/// size. Small fields such as `F32p` are useful for functional tests.
#[derive(Clone)]
pub struct Proof<F: PrimeFiniteField> {
    witness_commitment: Vec<F>,
    degree_0_commitment: F,
    degree_1_commitment: F,
    vole: vole::Opening<F>,
}

impl<F: PrimeFiniteField + FieldForFFT<2>> Proof<F> {
    /// Prove that the supplied private inputs satisfy `circuit`.
    ///
    /// The circuit executes once in the clear and once with the prover's
    /// committed wire polynomials. All supplied private inputs must be used,
    /// and every `assert_zero` must hold.
    pub fn prove<C, R>(
        circuit: &C,
        private_input: &[F],
        transcript: &mut MerlinTranscript,
        rng: &mut R,
    ) -> Result<Self>
    where
        C: for<'a> Circuit<ProverPreparer<'a, F>, Input = (), Output = ()>
            + Circuit<ProverTraverser<F>, Input = (), Output = ()>,
        R: CryptoRng,
    {
        vole::validate_field::<F>()?;
        let prepared = ProverPreparer::new(Some(private_input)).execute(circuit)?;
        Self::prove_prepared(circuit, prepared, transcript, rng)
    }

    fn prove_prepared<C, R>(
        circuit: &C,
        prepared: Prepared<F>,
        transcript: &mut MerlinTranscript,
        rng: &mut R,
    ) -> Result<Self>
    where
        C: Circuit<ProverTraverser<F>, Input = (), Output = ()>,
        R: CryptoRng,
    {
        let Prepared {
            witness,
            constraints,
            circuit_digest,
        } = prepared;
        let witness_len = witness.len();
        let mut transcript = Transcript::new::<F>(transcript, &circuit_digest, witness_len);
        let voles = vole::Prover::commit(vole::rows(witness_len), &mut transcript, rng);
        let (witness_commitment, tags): (Vec<F>, Vec<F>) = witness
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let (mask, tag) = voles.correlation(index);
                (*value - mask, tag)
            })
            .unzip();
        transcript.fields(b"prime witness commitment", &witness_commitment);
        let challenges = transcript.challenges(b"prime circuit constraint", constraints);
        let parts =
            ProverTraverser::new(witness, tags, challenges).execute(circuit, &circuit_digest)?;
        let (mask_value, mask_tag) = voles.correlation(vole::mask_index(witness_len));
        let degree_0_commitment = parts.degree_0 + mask_tag;
        let degree_1_commitment = parts.degree_1 + mask_value;
        transcript.fields(
            b"prime constraint coefficients",
            &[degree_0_commitment, degree_1_commitment],
        );
        let delta = transcript.challenge(b"prime circuit linear-form challenge");
        let vole = voles.open(delta, &mut transcript);
        Ok(Self {
            witness_commitment,
            degree_0_commitment,
            degree_1_commitment,
            vole,
        })
    }

    /// Verify a prime circuit proof without access to the private input.
    ///
    /// A structural pass determines the expected witness size and binds the
    /// circuit before any prover-controlled vector is passed to the VOLE
    /// verifier. Fiat–Shamir challenges are recomputed from the transcript.
    pub fn verify<C>(&self, circuit: &C, transcript: &mut MerlinTranscript) -> Result<()>
    where
        C: for<'a> Circuit<ProverPreparer<'a, F>, Input = (), Output = ()>
            + Circuit<VerifierTraverser<F>, Input = (), Output = ()>,
    {
        vole::validate_field::<F>()?;
        let prepared = ProverPreparer::new(None).execute(circuit)?;
        let witness_len = prepared.witness.len();
        if self.witness_commitment.len() != witness_len {
            bail!(
                ErrorKind::OtherError,
                "Prime proof witness length does not match the circuit"
            );
        }
        let rows = vole::rows(witness_len);
        self.vole.validate(rows)?;
        let mut transcript =
            Transcript::new::<F>(transcript, &prepared.circuit_digest, witness_len);
        let consistency_challenges = self.vole.commit_transcript(rows, &mut transcript);
        transcript.fields(b"prime witness commitment", &self.witness_commitment);
        let challenges = transcript.challenges(b"prime circuit constraint", prepared.constraints);
        transcript.fields(
            b"prime constraint coefficients",
            &[self.degree_0_commitment, self.degree_1_commitment],
        );
        let delta = transcript.challenge(b"prime circuit linear-form challenge");
        self.vole
            .verify(rows, delta, consistency_challenges, &mut transcript)?;

        let evaluations = self
            .witness_commitment
            .iter()
            .enumerate()
            .map(|(index, correction)| self.vole.evaluations[index] + *correction * delta)
            .collect();
        let aggregate = VerifierTraverser::new(evaluations, challenges, delta)
            .execute(circuit, &prepared.circuit_digest)?;
        let mask = self.vole.evaluations[vole::mask_index(witness_len)];
        if aggregate + mask != self.degree_0_commitment + delta * self.degree_1_commitment {
            bail!(
                ErrorKind::OtherError,
                "Invalid prime circuit constraint proof"
            );
        }
        Ok(())
    }

    /// Number of field correlations generated across the small-domain VOLE instances.
    pub fn num_voles(&self) -> usize {
        2 * vole::rows(self.witness_commitment.len()) * crate::vole_prime::parameters::NC
    }
}

#[cfg(test)]
mod tests;
