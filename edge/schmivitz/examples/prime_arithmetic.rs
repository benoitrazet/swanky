//! Prove knowledge of x and y satisfying 3(xy + 7) = 66 over a prime field.

use fancy_traits::{Circuit, FancyArithmetic, FancyConstant, FancyZeroKnowledge};
use merlin::Transcript;
use schmivitz::PrimeProof;
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field_ff_primes::Frs256p as F256p;

struct ArithmeticCircuit;

impl<B> Circuit<B> for ArithmeticCircuit
where
    B: FancyArithmetic<F256p> + FancyConstant<F256p> + FancyZeroKnowledge<F256p>,
{
    type Input = ();
    type Output = ();

    fn execute(&self, backend: &mut B, _: (), channel: &mut Channel) -> Result<()> {
        let x = backend.witness(channel)?;
        let y = backend.witness(channel)?;
        let product = backend.mul(&x, &y, channel)?;
        let shifted = backend.addc(&product, F256p::try_from(7u128).unwrap());
        let result = backend.mulc(&shifted, F256p::try_from(3u128).unwrap());
        let expected = backend.constant(F256p::try_from(66u128).unwrap());
        let difference = backend.sub(&result, &expected);
        backend.assert_zero(&difference, channel)
    }
}

fn main() -> Result<()> {
    let inputs = [
        F256p::try_from(3u128).unwrap(),
        F256p::try_from(5u128).unwrap(),
    ];
    let proof = PrimeProof::prove(
        &ArithmeticCircuit,
        &inputs,
        &mut Transcript::new(b"prime arithmetic example"),
        &mut rand::rng(),
    )?;
    proof.verify(
        &ArithmeticCircuit,
        &mut Transcript::new(b"prime arithmetic example"),
    )?;
    println!(
        "Prime arithmetic proof verified using {} field VOLE correlations.",
        proof.num_voles()
    );
    Ok(())
}
