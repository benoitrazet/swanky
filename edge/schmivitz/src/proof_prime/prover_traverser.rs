//! Prover evaluation of degree-two prime circuit constraints.

use fancy_traits::{Circuit, Fancy, FancyArithmetic, FancyConstant, FancyZeroKnowledge};
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field::PrimeFiniteField;

use super::trace::{self, Trace};

/// A witness value and the constant coefficient of its committed polynomial.
#[derive(Clone, Copy, Debug)]
pub struct Wire<F: PrimeFiniteField> {
    value: F,
    tag: F,
    id: u64,
}

impl<F: PrimeFiniteField> Default for Wire<F> {
    fn default() -> Self {
        Self {
            value: F::ZERO,
            tag: F::ZERO,
            id: u64::MAX,
        }
    }
}

pub(crate) struct Parts<F> {
    pub(crate) degree_0: F,
    pub(crate) degree_1: F,
}

/// Traverses a prime circuit with polynomials `tag + value * X`.
pub struct ProverTraverser<F: PrimeFiniteField> {
    witness: std::vec::IntoIter<F>,
    tags: std::vec::IntoIter<F>,
    challenges: std::vec::IntoIter<F>,
    degree_0: F,
    degree_1: F,
    trace: Trace,
}

impl<F: PrimeFiniteField> ProverTraverser<F> {
    pub(crate) fn new(witness: Vec<F>, tags: Vec<F>, challenges: Vec<F>) -> Self {
        Self {
            witness: witness.into_iter(),
            tags: tags.into_iter(),
            challenges: challenges.into_iter(),
            degree_0: F::ZERO,
            degree_1: F::ZERO,
            trace: Trace::default(),
        }
    }

    fn next_witness(&mut self) -> Result<(F, F)> {
        match (self.witness.next(), self.tags.next()) {
            (Some(value), Some(tag)) => Ok((value, tag)),
            _ => bail!(ErrorKind::OtherError, "Missing prime witness or VOLE tag"),
        }
    }

    fn challenge(&mut self) -> Result<F> {
        match self.challenges.next() {
            Some(challenge) => Ok(challenge),
            None => bail!(ErrorKind::OtherError, "Missing prime constraint challenge"),
        }
    }

    fn wire(
        &mut self,
        value: F,
        tag: F,
        operation: u8,
        inputs: &[u64],
        constant: Option<F>,
    ) -> Wire<F> {
        Wire {
            value,
            tag,
            id: self.trace.wire(operation, inputs, constant),
        }
    }

    pub(crate) fn execute<C: Circuit<Self, Input = (), Output = ()>>(
        mut self,
        circuit: &C,
        digest: &[u8; 32],
    ) -> Result<Parts<F>> {
        Channel::with(std::io::empty(), |channel| {
            circuit.execute(&mut self, (), channel)
        })?;
        if self.witness.len() != 0 || self.tags.len() != 0 || self.challenges.len() != 0 {
            bail!(
                ErrorKind::OtherError,
                "Prime prover traversal did not consume its witness and challenges"
            );
        }
        if self.trace.finish() != *digest {
            bail!(
                ErrorKind::OtherError,
                "Prime circuit changed between traversals"
            );
        }
        Ok(Parts {
            degree_0: self.degree_0,
            degree_1: self.degree_1,
        })
    }
}

impl<F: PrimeFiniteField> Fancy for ProverTraverser<F> {
    type Item = Wire<F>;
}

impl<F: PrimeFiniteField> FancyConstant<F> for ProverTraverser<F> {
    fn constant(&mut self, constant: F) -> Wire<F> {
        self.wire(constant, F::ZERO, trace::CONSTANT, &[], Some(constant))
    }
}

impl<F: PrimeFiniteField> FancyArithmetic<F> for ProverTraverser<F> {
    fn add(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(
            lhs.value + rhs.value,
            lhs.tag + rhs.tag,
            trace::ADD,
            &[lhs.id, rhs.id],
            None,
        )
    }

    fn sub(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(
            lhs.value - rhs.value,
            lhs.tag - rhs.tag,
            trace::SUB,
            &[lhs.id, rhs.id],
            None,
        )
    }

    fn mul(&mut self, lhs: &Wire<F>, rhs: &Wire<F>, _: &mut Channel) -> Result<Wire<F>> {
        let (value, tag) = self.next_witness()?;
        let chi = self.challenge()?;
        // (r_a + a X)(r_b + b X) - X(r_c + c X).
        // The X² coefficient vanishes when c = a b.
        self.degree_0 += chi * lhs.tag * rhs.tag;
        self.degree_1 += chi * (lhs.value * rhs.tag + rhs.value * lhs.tag - tag);
        Ok(self.wire(value, tag, trace::MUL, &[lhs.id, rhs.id], None))
    }

    fn addc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.value + constant,
            wire.tag,
            trace::ADD_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }

    fn mulc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.value * constant,
            wire.tag * constant,
            trace::MUL_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }
}

impl<F: PrimeFiniteField> FancyZeroKnowledge<F> for ProverTraverser<F> {
    fn witness(&mut self, _: &mut Channel) -> Result<Wire<F>> {
        let (value, tag) = self.next_witness()?;
        Ok(self.wire(value, tag, trace::WITNESS, &[], None))
    }

    fn assert_zero(&mut self, wire: &Wire<F>, _: &mut Channel) -> Result<()> {
        let chi = self.challenge()?;
        // X(r + value X) has no quadratic term for a zero wire.
        self.degree_1 += chi * wire.tag;
        self.trace.assert_zero::<F>(wire.id);
        Ok(())
    }
}
