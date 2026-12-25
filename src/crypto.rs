use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

use crate::{Error, Result};

pub(crate) const UNIT: usize = 512;
const CELL: usize = 16;
const CELLS: usize = UNIT / CELL;

/// The number that a block starts with when its place is the tweak.
pub(crate) fn first_unit(block: u64, block_size: u32) -> u64 {
    block.wrapping_mul(u64::from(block_size) / UNIT as u64)
}

#[derive(Clone, Copy)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// AES-128 in XTS mode over units of 512 bytes.
pub(crate) struct Xts {
    data: Aes128,
    tweak: Aes128,
}

impl Xts {
    pub fn new(data: &[u8; 16], tweak: &[u8; 16]) -> Self {
        Self {
            data: Aes128::new(&Array(*data)),
            tweak: Aes128::new(&Array(*tweak)),
        }
    }

    /// `unit` is the number of the first unit.
    pub fn encrypt(&self, unit: u64, data: &mut [u8]) -> Result<()> {
        self.apply(unit, data, Direction::Encrypt)
    }

    pub fn decrypt(&self, unit: u64, data: &mut [u8]) -> Result<()> {
        self.apply(unit, data, Direction::Decrypt)
    }

    fn apply(&self, first: u64, data: &mut [u8], direction: Direction) -> Result<()> {
        let (units, []) = data.as_chunks_mut::<UNIT>() else {
            return Err(Error::Corrupt("encrypted length"));
        };
        for (number, unit) in (0..).zip(units) {
            let number = u128::from(first.wrapping_add(number));
            let mut start = Array(number.to_le_bytes());
            self.tweak.encrypt_block(&mut start);
            let mut next = u128::from_le_bytes(start.0);
            let tweaks: [u128; CELLS] = core::array::from_fn(|_| {
                let tweak = next;
                next = (tweak << 1) ^ (0x87 & (tweak >> 127).wrapping_neg());
                tweak
            });
            let cells = unit.as_chunks_mut::<CELL>().0;
            mask(cells, &tweaks);
            let blocks = Array::cast_slice_from_core_mut(cells);
            match direction {
                Direction::Encrypt => self.data.encrypt_blocks(blocks),
                Direction::Decrypt => self.data.decrypt_blocks(blocks),
            }
            mask(cells, &tweaks);
        }
        Ok(())
    }
}

fn mask(cells: &mut [[u8; CELL]], tweaks: &[u128; CELLS]) {
    for (cell, tweak) in cells.iter_mut().zip(tweaks) {
        *cell = (u128::from_le_bytes(*cell) ^ tweak).to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector 4 of IEEE 1619-2007, checked with OpenSSL.
    #[test]
    fn matches_the_standard() {
        let key = |hex: u128| hex.to_be_bytes();
        let xts = Xts::new(
            &key(0x2718_2818_2845_9045_2353_6028_7471_3526),
            &key(0x3141_5926_5358_9793_2384_6264_3383_2795),
        );
        let plain: [u8; UNIT] = core::array::from_fn(|at| at as u8);
        let mut data = plain;
        xts.encrypt(0, &mut data).unwrap();
        assert_eq!(data[..16], key(0x27a7_479b_efa1_d476_489f_308c_d4cf_a6e2));
        assert_eq!(
            data[496..],
            key(0x0a28_2df9_2014_7bea_be42_1ee5_319d_0568)[..]
        );
        xts.decrypt(0, &mut data).unwrap();
        assert_eq!(data, plain);
        assert!(xts.decrypt(0, &mut data[1..]).is_err());
    }
}
