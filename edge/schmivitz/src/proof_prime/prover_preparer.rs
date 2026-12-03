//! Clear evaluation and extended-witness collection for prime arithmetic circuits.

use fancy_traits::{Circuit, Fancy, FancyArithmetic, FancyConstant, FancyZeroKnowledge};
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field::PrimeFiniteField;

use super::trace::{self, Trace};

pub(crate) struct Prepared<F> {
    pub(crate) witness: Vec<F>,
    pub(crate) constraints: usize,
    pub(crate) circuit_digest: [u8; 32],
}

/// Evaluates a prime circuit and records its inputs and multiplication outputs.
///
/// The same backend can perform a verifier-side structural pass with dummy
/// values. That pass records topology and public constants, not a witness.
pub struct ProverPreparer<'a, F: PrimeFiniteField> {
    private_input: Option<&'a [F]>,
    input_position: usize,
    witness: Vec<F>,
    constraints: usize,
    trace: Trace,
}

/// Clear field value associated with a circuit wire.
#[derive(Clone, Copy, Debug)]
pub struct Wire<F: PrimeFiniteField> {
    value: F,
    id: u64,
}

impl<F: PrimeFiniteField> Default for Wire<F> {
    fn default() -> Self {
        Self {
            value: F::ZERO,
            id: u64::MAX,
        }
    }
}

impl<'a, F: PrimeFiniteField> ProverPreparer<'a, F> {
    pub(crate) fn new(private_input: Option<&'a [F]>) -> Self {
        Self {
            private_input,
            input_position: 0,
            witness: Vec::new(),
            constraints: 0,
            trace: Trace::default(),
        }
    }

    pub(crate) fn execute<C: Circuit<Self, Input = (), Output = ()>>(
        mut self,
        circuit: &C,
    ) -> Result<Prepared<F>> {
        Channel::with(std::io::empty(), |channel| {
            circuit.execute(&mut self, (), channel)
        })?;
        if self
            .private_input
            .is_some_and(|inputs| self.input_position != inputs.len())
        {
            bail!(ErrorKind::OtherError, "Unused prime circuit private inputs");
        }
        Ok(Prepared {
            witness: self.witness,
            constraints: self.constraints,
            circuit_digest: self.trace.finish(),
        })
    }

    fn wire(&mut self, value: F, operation: u8, inputs: &[u64], constant: Option<F>) -> Wire<F> {
        Wire {
            value,
            id: self.trace.wire(operation, inputs, constant),
        }
    }
}

impl<F: PrimeFiniteField> Fancy for ProverPreparer<'_, F> {
    type Item = Wire<F>;
}

impl<F: PrimeFiniteField> FancyConstant<F> for ProverPreparer<'_, F> {
    fn constant(&mut self, constant: F) -> Wire<F> {
        self.wire(constant, trace::CONSTANT, &[], Some(constant))
    }
}

impl<F: PrimeFiniteField> FancyArithmetic<F> for ProverPreparer<'_, F> {
    fn add(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(lhs.value + rhs.value, trace::ADD, &[lhs.id, rhs.id], None)
    }

    fn sub(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(lhs.value - rhs.value, trace::SUB, &[lhs.id, rhs.id], None)
    }

    fn mul(&mut self, lhs: &Wire<F>, rhs: &Wire<F>, _: &mut Channel) -> Result<Wire<F>> {
        let value = lhs.value * rhs.value;
        self.witness.push(value);
        self.constraints += 1;
        Ok(self.wire(value, trace::MUL, &[lhs.id, rhs.id], None))
    }

    fn addc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.value + constant,
            trace::ADD_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }

    fn mulc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.value * constant,
            trace::MUL_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }
}

impl<F: PrimeFiniteField> FancyZeroKnowledge<F> for ProverPreparer<'_, F> {
    fn witness(&mut self, _: &mut Channel) -> Result<Wire<F>> {
        let value = match self.private_input {
            Some(inputs) => match inputs.get(self.input_position) {
                Some(value) => *value,
                None => bail!(ErrorKind::OtherError, "Missing prime circuit private input"),
            },
            None => F::ZERO,
        };
        self.input_position += 1;
        self.witness.push(value);
        Ok(self.wire(value, trace::WITNESS, &[], None))
    }

    fn assert_zero(&mut self, wire: &Wire<F>, _: &mut Channel) -> Result<()> {
        if self.private_input.is_some() && wire.value != F::ZERO {
            bail!(
                ErrorKind::OtherError,
                "Prime circuit assert_zero is not satisfied"
            );
        }
        self.constraints += 1;
        self.trace.assert_zero::<F>(wire.id);
        Ok(())
    }
}
