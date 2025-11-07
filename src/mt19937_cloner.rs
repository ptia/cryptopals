use std::{array, fmt::Binary, ops::BitOrAssign};

use num_traits::{PrimInt, Unsigned};

use crate::mt19937::*;

fn clone(mt_rng: &mut MTRng) -> MTRng {
    let state: [u32; N] = array::from_fn(|_| untemper(mt_rng.random()));
    MTRng::from_state(&state)
}

fn untemper(z: u32) -> u32 {
    let mut y = undo_shr_xor(z, L);
    y = undo_shl_masked_xor(y, T, C);
    y = undo_shl_masked_xor(y, S, B);
    y = undo_shr_xor(y, U);
    y
}

fn undo_shr_xor<Num: PrimInt + Unsigned + Binary + BitOrAssign>(z: Num, n: u8) -> Num {
    let n = n.into();
    let bit_size = size_of::<Num>() * 8;
    assert!(n < bit_size);

    let unchanged_bits_mask = !(Num::max_value() >> n); // The highest n bits are unchanged
    let mut y = z & unchanged_bits_mask; // Copy the highest n bits into the output
    for i in 0..(bit_size - n) {
        // Currently working on bit n + i from the left.
        let current_bit_mask = Num::one() << ((bit_size - 1) - (n + i));

        // Undo the xor operation, only get the current bit.
        let current_bit = (z ^ (y >> n)) & current_bit_mask;

        // The current bit is already in place and masked, add it to y.
        y |= current_bit;
    }
    y
}

fn undo_shl_masked_xor<Num: PrimInt + Unsigned + Binary + BitOrAssign>(
    z: Num,
    n: u8,
    mask: Num,
) -> Num {
    let n = n.into();
    let bit_size = size_of::<Num>() * 8;
    assert!(n > 0);
    assert!(n < bit_size);

    let unchanged_bits_mask = Num::max_value() >> (bit_size - n); // The lowest n bits are unchanged
    let mut y = z & unchanged_bits_mask; // Copy the lowest n bits into the output
    for i in 0..(bit_size - n) {
        // Currently working on bit n + i from the right
        let current_bit_mask = Num::one() << (n + i);

        // Undo the masked xor operation, only get the current bit.
        let current_bit = (z ^ ((y << n) & mask)) & current_bit_mask;

        // The current bit is already in place and masked, add it to y.
        y |= current_bit;
    }
    y
}

#[cfg(test)]
mod test {
    use rand::random;

    use super::*;
    #[test]
    fn test_undo_shr_xor() {
        let y: u32 = random();
        let n = 2;
        let z = y ^ (y >> n);
        let y_prime = undo_shr_xor(z, n);
        assert_eq!(y_prime, y);
    }

    #[test]
    fn test_undo_shl_unmasked_xor_known() {
        let y: u8 = 0b0101101;
        let n = 2;
        let z = y ^ (y << n);
        let y_prime = undo_shl_masked_xor(z, n, u8::MAX);
        assert_eq!(y_prime, y);
    }

    #[test]
    fn test_undo_shl_unmasked_xor_random() {
        let y: u32 = random();
        let n = 2;
        let z = y ^ (y << n);
        let y_prime = undo_shl_masked_xor(z, n, u32::MAX);
        assert_eq!(y_prime, y);
    }

    #[test]
    fn test_undo_shl_masked_xor_random() {
        let y: u32 = random();
        let z = y ^ ((y << S) & B);
        let y_prime = undo_shl_masked_xor(z, S, B);
        assert_eq!(y_prime, y);
    }

    #[test]
    fn test_untemper() {
        let x = random();
        let z = temper(x);
        let x_prime = untemper(z);

        assert_eq!(x, x_prime);
    }

    #[test]
    fn test_clone() {
        let seed = 123;
        let mut rng = Box::new(MTRng::new(seed));
        let mut cloned_rng = Box::new(clone(&mut rng));

        for _ in 0..1000 {
            assert_eq!(rng.random(), cloned_rng.random());
        }
    }
}
