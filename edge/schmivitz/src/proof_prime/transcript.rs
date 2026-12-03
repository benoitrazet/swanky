use swanky_field::PrimeFiniteField;

use crate::vole_prime::parameters::{D0, KC, MAX_LIMBS_SUPPORTED, NC, SECURITY_PARAM};

pub(crate) struct Transcript<'a>(&'a mut merlin::Transcript);

impl<'a> Transcript<'a> {
    pub(crate) fn new<F: PrimeFiniteField>(
        transcript: &'a mut merlin::Transcript,
        circuit_digest: &[u8; 32],
        witness_len: usize,
    ) -> Self {
        let mut modulus: Vec<u8> = F::modulus_int::<MAX_LIMBS_SUPPORTED>()
            .as_words()
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        // Use the field's canonical width, independently of native limb size.
        modulus.truncate(F::ZERO.to_bytes().len());
        transcript.append_message(b"protocol", b"schmivitz-prime-circuit-v1");
        transcript.append_message(b"field modulus", &modulus);
        transcript.append_message(b"circuit", circuit_digest);
        for (label, value) in [
            (b"security parameter".as_slice(), SECURITY_PARAM),
            (b"code dimension".as_slice(), KC),
            (b"code length".as_slice(), NC),
            (b"tree depth".as_slice(), D0),
            (b"extended witness length".as_slice(), witness_len),
        ] {
            transcript.append_message(label, &(value as u64).to_le_bytes());
        }
        Self(transcript)
    }

    pub(crate) fn bytes(&mut self, label: &'static [u8], bytes: &[u8]) {
        self.0.append_message(label, bytes);
    }

    pub(crate) fn fields<F: PrimeFiniteField>(&mut self, label: &'static [u8], values: &[F]) {
        let bytes: Vec<u8> = values.iter().flat_map(|value| value.to_bytes()).collect();
        self.bytes(label, &bytes);
    }

    pub(crate) fn challenge<F: PrimeFiniteField>(&mut self, label: &'static [u8]) -> F {
        let mut bytes = [0u8; 16];
        self.0.challenge_bytes(label, &mut bytes);
        F::from_uniform_bytes(&bytes)
    }

    pub(crate) fn challenges<F: PrimeFiniteField>(
        &mut self,
        label: &'static [u8],
        count: usize,
    ) -> Vec<F> {
        (0..count).map(|_| self.challenge(label)).collect()
    }

    pub(crate) fn opening_indices<F: PrimeFiniteField>(&mut self) -> Vec<F> {
        // Fixed prime parameters use sixteen depth-eight trees: every byte is
        // a valid leaf index, including 255.
        let mut indices = [0u8; NC];
        self.0
            .challenge_bytes(b"prime VOLE opening indices", &mut indices);
        indices
            .iter()
            .map(|index| {
                F::try_from(*index as u128)
                    .unwrap_or_else(|_| unreachable!("field contains all leaf indices"))
            })
            .collect()
    }
}
