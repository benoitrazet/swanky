//! Fixed parameters for the experimental prime-field protocol.

/// Computational security parameter ($`\lambda`$ in the paper).
pub const SECURITY_PARAM: usize = 128;

/// The number of GGM tree repetition
pub const TAU: usize = 16;
/// Number of instances of small-∆ VOLE
pub const NC: usize = TAU;
/// Dimension of linear code C
pub const KC: usize = NC / 2; // Kc should be power of 2, such that Nc <= 2*Kc (comes from the 2*k^th root of unity thingy in the RS encoding)

/// Larger bit length for small-∆ VOLE
pub const D0: usize = (SECURITY_PARAM + TAU - 1) / TAU;
/// Smaller bit length for small-∆ VOLE
pub const D1: usize = SECURITY_PARAM / TAU;

/// Larger GGM tree repetition
pub const T0: usize = (SECURITY_PARAM + (TAU - 1)) / TAU;
/// Smaller GGM tree repetition
pub const T1: usize = SECURITY_PARAM / TAU;

/// Sizes of ∆ space for small-∆ VOLE
pub const N0: usize = 1 << D0;
/// Sizes of ∆ space for small-∆ VOLE
pub const N1: usize = 1 << D1;

/// The maximum degree of the VOLE proofs
pub const MAX_DEG: usize = 32;

/// Maximum supported bit length for Fields
pub const MAX_BIT_LEN: usize = 2048;
/// size of one u64 taking one limb of the Field element
pub const ONE_LIMB: usize = 64;
/// Maximum limbs needed
pub const MAX_LIMBS_SUPPORTED: usize = MAX_BIT_LEN / ONE_LIMB;
