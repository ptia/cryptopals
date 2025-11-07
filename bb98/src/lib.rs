mod pkcs;

use num_bigint::BigUint;
use num_integer::Integer;
use num_iter::{range, range_from, range_inclusive};
use num_modular::ModularCoreOps as _;
use num_prime::RandPrime;
use num_traits::One;
use pkcs::*;
use std::cmp::{max, min};

fn biguint_bytes(n: &BigUint) -> usize {
    n.bits().div_ceil(8) as usize
}

pub fn rsa_keygen(bitlen: usize) -> (PubK, PrivK) {
    let p: BigUint = rand::thread_rng().gen_safe_prime(bitlen / 2);
    let q: BigUint = rand::thread_rng().gen_safe_prime(bitlen / 2);
    let n = &p * &q;
    let e = BigUint::from(3u8);
    let d = e.modinv(&((p - 1u8) * (q - 1u8))).unwrap();
    let pubk = PubK { e, n: n.clone() };
    let privk = PrivK { d, n: n.clone() };
    (pubk, privk)
}

pub struct PubK {
    e: BigUint,
    n: BigUint,
}

impl PubK {
    fn enc(&self, m: &BigUint) -> BigUint {
        assert!(m < &self.n);
        m.modpow(&self.e, &self.n)
    }

    pub fn padded_enc(&self, m: &[u8]) -> BigUint {
        let padded = pkcs_pad(m, biguint_bytes(&self.n));
        self.enc(&padded)
    }
}

pub struct PrivK {
    d: BigUint,
    n: BigUint,
}

impl PrivK {
    fn dec(&self, c: &BigUint) -> BigUint {
        assert!(c < &self.n);
        c.modpow(&self.d, &self.n)
    }

    pub fn padded_dec(&self, c: &BigUint) -> Option<Box<[u8]>> {
        pkcs_unpad(&self.dec(c))
    }
}

#[allow(non_snake_case, reason = "match mathematical notation in paper")]
pub fn bb98_decrypt(
    c: &BigUint,
    pubk: &PubK,
    mut pkcs_oracle: impl FnMut(&BigUint) -> bool,
    /*m: &BigUint,*/
) -> BigUint {
    //eprintln!("m: {m:#?}");

    let n = &pubk.n;
    let B = &(BigUint::one() << 8 * (biguint_bytes(&pubk.n) - 2));

    let mut test_s = |s: &BigUint| pkcs_oracle(&(c.mulm(pubk.enc(&s), n)));

    let pkcs_min = &(2u8 * B);
    let pkcs_max = &(3u8 * B - 1u8);

    let mut M = vec![(pkcs_min.clone(), pkcs_max.clone())];
    let mut s = n / (3u8 * B);
    for i in 0.. {
        eprintln!(
            "{} ({} intervals)",
            M.iter().map(|(a, b)| b - a + 1u8).sum::<BigUint>(),
            M.len()
        );
        // assert!(M.iter().any(|(a, b)| (a..=b).contains(&m)));

        // Find next s
        if i > 0
            && let [(a, b)] = M.as_slice()
        {
            if a == b {
                return a.clone();
            }

            'outer: for ref r in range_from((2u8 * (b * &s - 2u8 * B)) / n) {
                let s_min = (2u8 * B + r * n) / b;
                let s_max = (3u8 * B + r * n).div_ceil(a);
                for s_new in range(s_min, s_max) {
                    if test_s(&s_new) {
                        s = s_new;
                        break 'outer;
                    }
                }
            }
        } else {
            loop {
                s += 1u8;
                if test_s(&s) {
                    break;
                }
            }
        }
        // assert!((pkcs_min..=pkcs_max).contains(&&(m * &s % &pubk.n)));

        // Update ranges
        M = M
            .iter()
            .flat_map(|(a, b)| {
                let r_min = (a * &s - pkcs_max).div_ceil(n);
                let r_max = (b * &s - pkcs_min).div_floor(n);
                range_inclusive(r_min, r_max).map(|r| {
                    let a = a.clone();
                    let b = b.clone();
                    let aa = (pkcs_min + &r * n).div_ceil(&s);
                    let bb = (pkcs_max + &r * n).div_floor(&s);
                    (max(a, aa), min(b, bb))
                })
            })
            .collect();
    }

    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_enc_dec() {
        let (pubk, privk) = rsa_keygen(256);
        let m = b"hello world";

        let c = pubk.padded_enc(m);
        let m_decrypt = privk.padded_dec(&c).unwrap();

        assert_eq!(*m, *m_decrypt);
    }

    #[test]
    fn bb98() {
        let (pubk, privk) = rsa_keygen(256);
        let mut call_count: usize = 0;
        let pkcs_oracle = |c: &BigUint| {
            call_count += 1;
            is_pkcs_compliant(&privk.dec(c), biguint_bytes(&privk.n))
        };

        let m = b"hello world";
        let c = pubk.padded_enc(m);
        let m_recovered = bb98_decrypt(&c, &pubk, pkcs_oracle);
        let m_recovered = pkcs_unpad(&m_recovered).unwrap();
        assert_eq!(*m, *m_recovered);
        println!("Oracle call count: {call_count}");
    }
}
