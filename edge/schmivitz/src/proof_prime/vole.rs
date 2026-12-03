//! Circuit-facing phases of the prime subspace VOLE and linear-form check.

use hybrid_array::typenum::Unsigned;
use rand::CryptoRng;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field::PrimeFiniteField;
use swanky_field_fft::FieldForFFT;

use super::transcript::Transcript;
use crate::vole_prime::{
    commitment::Pdecom,
    crypto_primitives::{Com, H1, IV, h1},
    functionality::{P1, P2, VoleProver, prover_p1, prover_p2, prover_p3, verifier_parallel},
    parameters::{D0, D1, KC, MAX_LIMBS_SUPPORTED, N0, NC, T0, TAU},
    reed_solomon::reed_solomon_encode,
};

// The leaf sampler and proof layout below implement the existing fixed
// sixteen-tree, depth-eight prime parameter set.
const _: () = assert!(TAU == 16 && NC == 16 && KC == 8 && D0 == 8 && D1 == 8);

/// Public portion of the subspace VOLE and its linear-form opening.
#[derive(Clone)]
pub(crate) struct Opening<F: PrimeFiniteField> {
    pub(crate) iv: IV,
    pub(crate) commitment: Com,
    pub(crate) corrections: Vec<F>,
    pub(crate) consistency_values: Vec<F>,
    pub(crate) consistency_hash: H1,
    pub(crate) evaluations: Vec<F>,
    pub(crate) evaluation_hash: H1,
    pub(crate) trees: Vec<Pdecom>,
}

pub(crate) struct Prover<F: PrimeFiniteField> {
    rows: usize,
    p1: P1<F>,
    consistency_values: Vec<F>,
    consistency_hash: H1,
    iv: IV,
}

pub(crate) fn validate_field<F: PrimeFiniteField>() -> Result<()> {
    if F::NumberOfBitsInBitDecomposition::USIZE < 32 {
        bail!(
            ErrorKind::OtherError,
            "Prime VOLE requires fields of at least 32 bits"
        );
    }
    if F::MIN_LIMBS_NEEDED > MAX_LIMBS_SUPPORTED {
        bail!(
            ErrorKind::OtherError,
            "Prime field exceeds the VOLE limb limit"
        );
    }
    let order = (F::ZERO - F::ONE).as_int::<MAX_LIMBS_SUPPORTED>();
    if order.as_words()[0].trailing_zeros() < NC.trailing_zeros() {
        bail!(
            ErrorKind::OtherError,
            "Prime VOLE requires a sixteenth root of unity"
        );
    }
    Ok(())
}

pub(crate) fn rows(witness_len: usize) -> usize {
    // Pack witnesses into KC columns, reserve a full masking row, and
    // retain three independent padding rows for the two consistency hashes.
    witness_len.div_ceil(KC) + 1 + 3
}

pub(crate) fn mask_index(witness_len: usize) -> usize {
    witness_len.div_ceil(KC) * KC
}

fn append_commitment<F: PrimeFiniteField>(proof: &Opening<F>, transcript: &mut Transcript<'_>) {
    transcript.bytes(b"prime VOLE IV", &proof.iv);
    transcript.bytes(b"prime VOLE commitment", &proof.commitment);
    transcript.fields(b"prime VOLE corrections", &proof.corrections);
}

fn append_consistency<F: PrimeFiniteField>(proof: &Opening<F>, transcript: &mut Transcript<'_>) {
    transcript.fields(b"prime VOLE consistency values", &proof.consistency_values);
    transcript.bytes(
        b"prime VOLE consistency hash",
        proof.consistency_hash.as_ref(),
    );
}

fn append_evaluations<F: PrimeFiniteField>(proof: &Opening<F>, transcript: &mut Transcript<'_>) {
    transcript.fields(b"prime VOLE linear form", &proof.evaluations);
    transcript.bytes(
        b"prime VOLE linear form hash",
        proof.evaluation_hash.as_ref(),
    );
}

impl<F: PrimeFiniteField + FieldForFFT<2>> Prover<F> {
    pub(crate) fn commit<R: CryptoRng>(
        rows: usize,
        transcript: &mut Transcript<'_>,
        rng: &mut R,
    ) -> Self {
        let mut root = [0u8; 16];
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut root);
        rng.fill_bytes(&mut iv);
        let p1 = prover_p1(root, iv, 2 * rows, TAU, NC, KC, D0, D1);
        transcript.bytes(b"prime VOLE IV", &iv);
        transcript.bytes(b"prime VOLE commitment", &p1.com);
        transcript.fields(b"prime VOLE corrections", &p1.C);
        let challenges = transcript.challenges(b"prime VOLE consistency challenge", 4 * rows);
        let P2 { h_small, U_tilde } = prover_p2(
            p1.U1.clone(),
            p1.P.clone(),
            challenges,
            p1.V.clone(),
            2 * rows,
            KC,
            NC,
        );
        transcript.fields(b"prime VOLE consistency values", &U_tilde);
        transcript.bytes(b"prime VOLE consistency hash", h_small.as_ref());
        Self {
            rows,
            p1,
            consistency_values: U_tilde,
            consistency_hash: h_small,
            iv,
        }
    }

    /// The polynomial at a row-major circuit position is `tag + mask * X`.
    pub(crate) fn correlation(&self, index: usize) -> (F, F) {
        let row = index / KC;
        let column = index % KC;
        let offset = column * 2 * self.rows + row;
        (self.p1.U1[offset], self.p1.U1[offset + self.rows])
    }

    pub(crate) fn open(self, delta: F, transcript: &mut Transcript<'_>) -> Opening<F> {
        let mut evaluations = Vec::with_capacity(self.rows * KC);
        for row in 0..self.rows {
            for column in 0..KC {
                let (mask, tag) = self.correlation(row * KC + column);
                evaluations.push(tag + mask * delta);
            }
        }
        let mut bytes = Vec::new();
        // Match the column-group ordering used by the existing prime LF check.
        for columns in [0..KC, KC..NC] {
            for row in 0..self.rows {
                for column in columns.clone() {
                    let value = self.p1.V[column][row + self.rows] + delta * self.p1.V[column][row];
                    bytes.extend_from_slice(&value.to_bytes());
                }
            }
        }
        let mut proof = Opening {
            iv: self.iv,
            commitment: self.p1.com,
            corrections: self.p1.C,
            consistency_values: self.consistency_values,
            consistency_hash: self.consistency_hash,
            evaluations,
            evaluation_hash: h1(&bytes),
            trees: Vec::new(),
        };
        append_evaluations(&proof, transcript);
        let indices = transcript.opening_indices();
        proof.trees = prover_p3::<F>(indices, NC, T0, D0, self.p1.decom);
        proof
    }
}

impl<F: PrimeFiniteField + FieldForFFT<2>> Opening<F> {
    pub(crate) fn validate(&self, rows: usize) -> Result<()> {
        if self.corrections.len() != 2 * rows * (NC - KC)
            || self.consistency_values.len() != 2 * KC
            || self.evaluations.len() != rows * KC
            || self.trees.len() != TAU
            || self.trees.iter().any(|tree| tree.0.len() != D0)
        {
            bail!(ErrorKind::OtherError, "Malformed prime VOLE opening");
        }
        Ok(())
    }

    pub(crate) fn commit_transcript(&self, rows: usize, transcript: &mut Transcript<'_>) -> Vec<F> {
        append_commitment(self, transcript);
        let challenges = transcript.challenges(b"prime VOLE consistency challenge", 4 * rows);
        append_consistency(self, transcript);
        challenges
    }

    pub(crate) fn verify(
        &self,
        rows: usize,
        delta: F,
        challenges: Vec<F>,
        transcript: &mut Transcript<'_>,
    ) -> Result<()> {
        append_evaluations(self, transcript);
        let indices: Vec<F> = transcript.opening_indices();
        let small = VoleProver {
            com: self.commitment,
            C: self.corrections.clone(),
            chall: challenges,
            U_tilde: self.consistency_values.clone(),
            h_small: self.consistency_hash,
            delta: indices.clone(),
            decom_delta: self.trees.clone(),
        };
        let verified = verifier_parallel(small, self.iv, 2 * rows, TAU, N0, D0, D1, T0, NC, KC);
        if !verified.is_verifier {
            bail!(
                ErrorKind::OtherError,
                "Invalid prime VOLE consistency proof"
            );
        }
        let mut columns = vec![F::ZERO; rows * KC];
        for row in 0..rows {
            for column in 0..KC {
                columns[column * rows + row] = self.evaluations[row * KC + column];
            }
        }
        let code = reed_solomon_encode(KC, NC, columns, rows, NC);
        let mut bytes = Vec::new();
        for columns in [0..KC, KC..NC] {
            for row in 0..rows {
                for column in columns.clone() {
                    let value = verified.Q[column][row + rows] + delta * verified.Q[column][row]
                        - code[column * rows + row] * indices[column];
                    bytes.extend_from_slice(&value.to_bytes());
                }
            }
        }
        if h1(&bytes).as_ref() != self.evaluation_hash.as_ref() {
            bail!(
                ErrorKind::OtherError,
                "Invalid prime VOLE linear-form proof"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use swanky_field::FiniteRing;
    use swanky_field_ff_primes::F128p;
    use swanky_rng::Aes128Rng;

    #[test]
    fn consistency_and_linear_form_tampering_fail_even_with_valid_tree_openings() -> Result<()> {
        let rows = rows(0);
        let delta = F128p::try_from(17u128).unwrap();
        let mut merlin = merlin::Transcript::new(b"prime VOLE rejection test");
        let mut transcript = Transcript::new::<F128p>(&mut merlin, &[0; 32], 0);
        let mut rng = Aes128Rng::from_seed([19u8; 16].into());
        let prover = Prover::<F128p>::commit(rows, &mut transcript, &mut rng);
        let decom = prover.p1.decom.clone();
        let opening = prover.open(delta, &mut transcript);

        type Mutation = (&'static str, fn(&mut Opening<F128p>), &'static str);
        let mutations: &[Mutation] = &[
            (
                "linear form",
                |p| p.evaluations[0] += F128p::ONE,
                "linear-form",
            ),
            (
                "linear form hash",
                |p| p.evaluation_hash.0[0] ^= 1,
                "linear-form",
            ),
            (
                "consistency values",
                |p| p.consistency_values[0] += F128p::ONE,
                "consistency",
            ),
            (
                "consistency hash",
                |p| p.consistency_hash.0[0] ^= 1,
                "consistency",
            ),
        ];
        for (name, mutate, expected_error) in mutations {
            let mut forged = opening.clone();
            mutate(&mut forged);

            // A malicious prover knows all tree seeds. Reopen the original
            // committed trees at the new Fiat–Shamir indices, so rejection
            // must come from the VOLE checks rather than a bad tree opening.
            let mut merlin = merlin::Transcript::new(b"prime VOLE rejection test");
            let mut transcript = Transcript::new::<F128p>(&mut merlin, &[0; 32], 0);
            forged.commit_transcript(rows, &mut transcript);
            append_evaluations(&forged, &mut transcript);
            let indices = transcript.opening_indices();
            forged.trees = prover_p3::<F128p>(indices, NC, T0, D0, decom.clone());

            let mut merlin = merlin::Transcript::new(b"prime VOLE rejection test");
            let mut transcript = Transcript::new::<F128p>(&mut merlin, &[0; 32], 0);
            let challenges = forged.commit_transcript(rows, &mut transcript);
            let error = forged
                .verify(rows, delta, challenges, &mut transcript)
                .unwrap_err();
            assert!(
                error.to_string().contains(expected_error),
                "{name}: {error}"
            );
        }
        Ok(())
    }
}
