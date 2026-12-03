//! Fixed-size adapters to the shared binary vector commitment at 128-bit security.

use crate::parameters::Binary128Bit;
use crate::vole::all_but_one_vc;

use super::crypto_primitives::{Com, H1, IV, Key, Seed, h1};

pub(crate) type Keys = all_but_one_vc::Keys<Binary128Bit>;
pub(crate) type Decom = (Keys, Vec<Com>);
pub(crate) type Pdecom = (Vec<Key>, Com);

pub(crate) fn h1_on_coms(coms: &[Com]) -> H1 {
    let bytes: Vec<u8> = coms.iter().flatten().copied().collect();
    h1(&bytes)
}

pub(crate) fn tree(iv: IV, r: Key, depth: usize) -> (Keys, Vec<Seed>, Vec<Com>) {
    let (keys, seeds, coms) = all_but_one_vc::tree::<Binary128Bit>(iv, r.into(), depth);
    (
        keys,
        seeds.into_iter().map(|seed| seed.0).collect(),
        coms.into_iter().map(|com| com.0).collect(),
    )
}

pub(crate) fn commit(r: Key, iv: IV, depth: usize) -> (Com, Decom, Vec<Seed>) {
    let (com, (keys, coms), seeds) = all_but_one_vc::commit::<Binary128Bit>(r.into(), iv, depth);
    (
        com.0,
        (keys, coms.into_iter().map(|com| com.0).collect()),
        seeds.into_iter().map(|seed| seed.0).collect(),
    )
}
