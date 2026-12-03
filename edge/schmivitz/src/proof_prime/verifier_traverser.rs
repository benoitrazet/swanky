//! Verifier evaluation of prime circuit constraints at the VOLE challenge.

use fancy_traits::{Circuit, Fancy, FancyArithmetic, FancyConstant, FancyZeroKnowledge};
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field::PrimeFiniteField;

use super::trace::{self, Trace};

/// Evaluation of a committed wire polynomial at the verifier's challenge.
#[derive(Clone, Copy, Debug)]
pub struct Wire<F: PrimeFiniteField> {
    evaluation: F,
    id: u64,
}

impl<F: PrimeFiniteField> Default for Wire<F> {
    fn default() -> Self {
        Self {
            evaluation: F::ZERO,
            id: u64::MAX,
        }
    }
}

/// Traverses a prime circuit using authenticated wire evaluations.
pub struct VerifierTraverser<F: PrimeFiniteField> {
    evaluations: std::vec::IntoIter<F>,
    challenges: std::vec::IntoIter<F>,
    delta: F,
    aggregate: F,
    trace: Trace,
}

impl<F: PrimeFiniteField> VerifierTraverser<F> {
    pub(crate) fn new(evaluations: Vec<F>, challenges: Vec<F>, delta: F) -> Self {
        Self {
            evaluations: evaluations.into_iter(),
            challenges: challenges.into_iter(),
            delta,
            aggregate: F::ZERO,
            trace: Trace::default(),
        }
    }

    fn next_evaluation(&mut self) -> Result<F> {
        match self.evaluations.next() {
            Some(value) => Ok(value),
            None => bail!(ErrorKind::OtherError, "Missing prime masked witness"),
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
        evaluation: F,
        operation: u8,
        inputs: &[u64],
        constant: Option<F>,
    ) -> Wire<F> {
        Wire {
            evaluation,
            id: self.trace.wire(operation, inputs, constant),
        }
    }

    pub(crate) fn execute<C: Circuit<Self, Input = (), Output = ()>>(
        mut self,
        circuit: &C,
        digest: &[u8; 32],
    ) -> Result<F> {
        Channel::with(std::io::empty(), |channel| {
            circuit.execute(&mut self, (), channel)
        })?;
        if self.evaluations.len() != 0 || self.challenges.len() != 0 {
            bail!(
                ErrorKind::OtherError,
                "Prime verifier traversal did not consume its witness and challenges"
            );
        }
        if self.trace.finish() != *digest {
            bail!(
                ErrorKind::OtherError,
                "Prime circuit changed between traversals"
            );
        }
        Ok(self.aggregate)
    }
}

impl<F: PrimeFiniteField> Fancy for VerifierTraverser<F> {
    type Item = Wire<F>;
}

impl<F: PrimeFiniteField> FancyConstant<F> for VerifierTraverser<F> {
    fn constant(&mut self, constant: F) -> Wire<F> {
        self.wire(constant * self.delta, trace::CONSTANT, &[], Some(constant))
    }
}

impl<F: PrimeFiniteField> FancyArithmetic<F> for VerifierTraverser<F> {
    fn add(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(
            lhs.evaluation + rhs.evaluation,
            trace::ADD,
            &[lhs.id, rhs.id],
            None,
        )
    }

    fn sub(&mut self, lhs: &Wire<F>, rhs: &Wire<F>) -> Wire<F> {
        self.wire(
            lhs.evaluation - rhs.evaluation,
            trace::SUB,
            &[lhs.id, rhs.id],
            None,
        )
    }

    fn mul(&mut self, lhs: &Wire<F>, rhs: &Wire<F>, _: &mut Channel) -> Result<Wire<F>> {
        let evaluation = self.next_evaluation()?;
        let chi = self.challenge()?;
        self.aggregate += chi * (lhs.evaluation * rhs.evaluation - self.delta * evaluation);
        Ok(self.wire(evaluation, trace::MUL, &[lhs.id, rhs.id], None))
    }

    fn addc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.evaluation + constant * self.delta,
            trace::ADD_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }

    fn mulc(&mut self, wire: &Wire<F>, constant: F) -> Wire<F> {
        self.wire(
            wire.evaluation * constant,
            trace::MUL_CONSTANT,
            &[wire.id],
            Some(constant),
        )
    }
}

impl<F: PrimeFiniteField> FancyZeroKnowledge<F> for VerifierTraverser<F> {
    fn witness(&mut self, _: &mut Channel) -> Result<Wire<F>> {
        let evaluation = self.next_evaluation()?;
        Ok(self.wire(evaluation, trace::WITNESS, &[], None))
    }

    fn assert_zero(&mut self, wire: &Wire<F>, _: &mut Channel) -> Result<()> {
        let chi = self.challenge()?;
        self.aggregate += chi * self.delta * wire.evaluation;
        self.trace.assert_zero::<F>(wire.id);
        Ok(())
    }
}
