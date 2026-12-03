use swanky_field::PrimeFiniteField;

pub(crate) const CONSTANT: u8 = 0;
pub(crate) const WITNESS: u8 = 1;
pub(crate) const ADD: u8 = 2;
pub(crate) const SUB: u8 = 3;
pub(crate) const MUL: u8 = 4;
pub(crate) const ADD_CONSTANT: u8 = 5;
pub(crate) const MUL_CONSTANT: u8 = 6;
pub(crate) const ASSERT_ZERO: u8 = 7;

/// Records public circuit topology and constants, excluding private wire values.
pub(crate) struct Trace {
    hash: blake3::Hasher,
    next_wire: u64,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            hash: blake3::Hasher::new_derive_key("schmivitz prime arithmetic circuit v1"),
            next_wire: 0,
        }
    }
}

impl Trace {
    pub(crate) fn wire<F: PrimeFiniteField>(
        &mut self,
        operation: u8,
        inputs: &[u64],
        constant: Option<F>,
    ) -> u64 {
        self.record(operation, inputs, constant);
        let id = self.next_wire;
        self.next_wire += 1;
        id
    }

    pub(crate) fn assert_zero<F: PrimeFiniteField>(&mut self, id: u64) {
        self.record::<F>(ASSERT_ZERO, &[id], None);
    }

    fn record<F: PrimeFiniteField>(&mut self, operation: u8, inputs: &[u64], constant: Option<F>) {
        self.hash.update(&[operation]);
        for input in inputs {
            self.hash.update(&input.to_le_bytes());
        }
        if let Some(value) = constant {
            self.hash.update(&value.to_bytes());
        }
    }

    pub(crate) fn finish(&self) -> [u8; 32] {
        *self.hash.finalize().as_bytes()
    }
}
