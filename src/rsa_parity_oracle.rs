use crypto_bigint::{Bounded, Encoding, U1024};
use num_integer::Integer;
use num_traits::ConstZero;

use crate::{buf_fmt::buf_fmt, rsa::*};

// a toy version of the parity oracle
fn guess_m(m: u64, n: u64) {
    assert!(m < n);
    assert!(n.is_odd());

    // oracle tells you lsb of mul*m mod n
    let mul_lsb_oracle = move |mul: u64| (((mul * m) % n) & 1) != 0;

    let mut lo = 0u64;
    let mut mul = 1u64;

    let guess_lo = |lo: u64, mul: u64| (lo * n).div_floor(mul);
    let guess_hi = |lo: u64, mul: u64| ((lo + 1) * n).div_ceil(mul);
    for _ in 0..n.bit_width() {
        println!("{m} ∈ [{}, {})", guess_lo(lo, mul), guess_hi(lo, mul));
        // mul*m ∈ [lo*n, (lo+1)*n)
        // i.e. mul*m is between two multiples of n
        // base case (mul=1): m ∈ [0, n) by rsa construction

        assert!((lo * n..(lo + 1) * n).contains(&(mul * m))); // we cannot make this assert if we don't know m

        // mul' = 2*mul
        // mul'*m ∈ [2*lo*n, 2*(lo+1)*n)
        //        = [2*lo*n, (2*lo+1)*n) ∪ [(2*lo+1)*n, (2*lo+2)*n)
        //          ^^^^^^CASE A^^^^^^^^   ^^^^^^^^^CASE B^^^^^^^^^
        // i.e. mul'm is now between three multiples of n
        // base case (mul=1, mul'=2) 2m ∈ [0, 2n) = [0, n) ∪ [n, 2n)
        //
        // we can now narrow it down considering the LSB of (mul'*m) mod n
        // Remember:
        //   - mul'*m (without mod) is even (since mul' is even)
        //   - n is odd
        //
        // CASE A
        // mul'*m = 2*lo*n + (mul'*m) mod n
        // ^even^   ^even^   ^^^^^even^^^^^
        //
        // CASE B
        // mul'*m = (2*lo+1)*n + (mul'*m) mod n
        // ^even^   ^^^^odd^^^   ^^^^^odd^^^^^^
        //
        // Since there are no other cases, we can use the LSB of mul'*m mod n
        // to restrict it to either CASE A or CASE B.
        //
        // So we can move lo:
        // CASE A: lo' = 2*lo
        // CASE B: lo' = 2*lo+1
        //
        // We have reestablished the inductive hypothesis:
        // mul'*m ∈ [lo'*n, (lo'+1)*n)

        mul *= 2;

        // use oracle to narrow to half the new range
        let lsb = mul_lsb_oracle(mul);

        if lsb {
            // CASE B: mul*m mod n is odd
            lo = 2 * lo + 1;
        } else {
            // CASE A: mul*m mod n is even
            lo = 2 * lo;
        }
    }

    let guess_hi = guess_hi(lo, mul);
    let guess_lo = guess_lo(lo, mul);
    let m_guess = match guess_hi - guess_lo {
        0 => panic!("range empty"),
        1 => guess_lo,
        2 => {
            let m_lsb = mul_lsb_oracle(1);
            let guess_lo_lsb = guess_lo.is_odd();
            if m_lsb == guess_lo_lsb {
                guess_lo
            } else {
                guess_lo + 1
            }
        }
        _ => panic!("range too wide"),
    };

    assert_eq!(m, m_guess);
}

fn eprint_dec_parity(
    lo: &U1024,
    mid: &U1024,
    hi: &U1024,
    pub_k: &PubK,
    multiplier_enc: &U1024,
    is_dec_odd: &impl Fn(&U1024) -> bool,
) {
    assert!(lo <= hi);
    eprint!("parity: ");
    let mut i = U1024::ZERO;
    while i < pub_k.modulus() {
        if i == *lo {
            eprint!("[");
        } else if i == *mid {
            eprint!(".");
        } else if i == *hi {
            eprint!("]");
        }
        let probe = pub_k
            .encrypt(&i)
            .mul_mod(&multiplier_enc, pub_k.modulus().as_nz_ref());
        let dec_odd = is_dec_odd(&probe);
        if dec_odd {
            eprint!("1");
        } else {
            eprint!("0");
        }
        if i >= *lo && i < *hi {
            assert_eq!(dec_odd, i >= *mid, " not matching: {i}");
        }

        i += U1024::ONE;
    }
    eprintln!();
}

pub fn decode_rsa_with_parity_oracle(
    enc: &U1024,
    pub_k: &PubK,
    lsb_oracle: impl Fn(&U1024) -> bool,
) -> U1024 {
    // see guess_m for details

    let n = pub_k.modulus();
    let mul_lsb_oracle =
        move |mul: &U1024| lsb_oracle(&pub_k.encrypt(mul).mul_mod(enc, n.as_nz_ref()));

    let mut lo = U1024::ZERO;
    let mut mul = U1024::ONE;

    for _ in 0..n.bits() {
        // I don't know why it still works with mul_mod. but it does. I did the maths with just multiplication
        mul = mul.mul_mod(&U1024::from(2u8), n.as_nz_ref());

        // use oracle to narrow to half the new range
        let lsb = mul_lsb_oracle(&mul);

        if lsb {
            lo = U1024::from(2u8) * lo + U1024::ONE;
        } else {
            lo = U1024::from(2u8) * lo;
        }
    }

    // mul*m ∈ [lo*n, (lo+1)*n) and we know this range is collaped to two numbers
    // mul = 2^(n.bits()); so floor(x / mul) = x >> n.bits()
    let guess_lo = lo.widening_mul(&n) >> n.bits();

    // after the widened shift we have to drop the MSB (they should be zero)
    // so convert to le and take only the beginning
    let mut guess_lo = U1024::from_le_bytes(*guess_lo.to_le_bytes().split_array_ref().0);

    // The range might still be 2 numbers: guess_lo and guess_lo + 1. just check which one encrypts to enc
    if pub_k.encrypt(&guess_lo) != *enc {
        guess_lo += U1024::ONE;
    }

    guess_lo
}

#[cfg(test)]
mod tests {
    use openssl::base64;

    use super::*;

    #[test]
    fn parity_oracle_decrypt() {
        let (pub_k, priv_k) = rsa_keygen();

        let is_dec_odd = move |enc: &U1024| priv_k.decrypt(enc).bit_vartime(0);

        let mut msg = base64::decode_block("VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==").unwrap();
        assert!(msg.len() <= U1024::BYTES);
        while msg.len() < U1024::BYTES {
            msg.insert(0, 0);
        }
        let msg_bigint = U1024::from_be_slice(&msg);

        let enc = pub_k.encrypt(&msg_bigint);
        let dec = decode_rsa_with_parity_oracle(&enc, &pub_k, is_dec_odd).to_be_bytes();

        let msg = str::from_utf8(&msg).unwrap();
        let dec = str::from_utf8(&dec).unwrap();

        println!("{dec}");

        assert_eq!(msg, dec);
    }

    #[test]
    fn toy_parity_oracle_decrypt() {
        let (pub_k, priv_k) = rsa_toy_keygen();

        let is_dec_odd = move |enc: &U1024| priv_k.decrypt(enc).bit_vartime(0);

        let msg = U1024::from(0x27u8);

        let enc = pub_k.encrypt(&msg);
        let dec = decode_rsa_with_parity_oracle(&enc, &pub_k, is_dec_odd);

        assert_eq!(msg, dec);
    }

    #[test]
    fn guess_m_test() {
        let n = 83 * 67;
        for m in 0..n {
            guess_m(m, n);
        }
    }
}
