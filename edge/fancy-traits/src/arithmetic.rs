//! Arithmetic operations for field-valued circuits.

use crate::Fancy;
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field::FiniteField;

/// Extension of [`Fancy`] for arithmetic over a finite field.
///
/// Addition, subtraction, and operations with public constants are local.
/// Multiplication may communicate through the supplied channel.
pub trait FancyArithmetic<FF: FiniteField>: Fancy {
    /// Add two wires.
    fn add(&mut self, lhs: &Self::Item, rhs: &Self::Item) -> Self::Item;

    /// Subtract `rhs` from `lhs`.
    fn sub(&mut self, lhs: &Self::Item, rhs: &Self::Item) -> Self::Item;

    /// Multiply two wires.
    fn mul(
        &mut self,
        lhs: &Self::Item,
        rhs: &Self::Item,
        channel: &mut Channel,
    ) -> Result<Self::Item>;

    /// Add a public field constant to a wire.
    fn addc(&mut self, wire: &Self::Item, constant: FF) -> Self::Item;

    /// Multiply a wire by a public field constant.
    fn mulc(&mut self, wire: &Self::Item, constant: FF) -> Self::Item;

    /// Negate a wire.
    fn negate(&mut self, wire: &Self::Item) -> Self::Item {
        self.mulc(wire, -FF::ONE)
    }
}
