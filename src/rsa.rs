use std::iter::repeat;

use crypto_bigint::{
    Bounded, Encoding, Odd, U1024,
    modular::{MontyForm, MontyParams},
};
use openssl::sha::sha1;

const PREFIX: [u8; 2] = [0x00, 0x01];
const ASN1_SHA1: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
];

pub struct PubK {
    e: U1024,
    pub monty_n: MontyParams<{ U1024::LIMBS }>,
}

impl PubK {
    pub fn encrypt(&self, m: &U1024) -> U1024 {
        assert!(*m < self.modulus());
        let monty_m = MontyForm::new(m, self.monty_n);
        monty_m.pow(&self.e).retrieve()
    }

    pub fn modulus(&self) -> Odd<U1024> {
        *self.monty_n.modulus()
    }

    // This is a bad way to check and its vulnerable since it skips and not checks the padding, also not checking that nothing is after the hash
    pub fn check_sign(&self, msg: &[u8], signature: U1024) -> bool {
        let num = dbg!(
            MontyForm::new(&signature, self.monty_n)
                .pow(&self.e)
                .retrieve()
        )
        .to_be_bytes();

        let mut block = num.as_slice();

        if block[0..PREFIX.len()] != PREFIX {
            return false;
        }
        block = &block[PREFIX.len()..];

        if block[0] != 0xFF {
            return false;
        }
        while block[0] == 0xFF {
            block = &block[1..];
        }

        if block[0..ASN1_SHA1.len()] != ASN1_SHA1 {
            return false;
        }
        block = &block[ASN1_SHA1.len()..];

        let expected_hash = sha1(msg);
        let hash = &block[..expected_hash.len()];

        hash == expected_hash
    }
}

pub struct PrivK {
    d: U1024,
    monty_n: MontyParams<{ U1024::LIMBS }>,
}

impl PrivK {
    pub fn decrypt(&self, m: &U1024) -> U1024 {
        let monty_m = MontyForm::new(m, self.monty_n);
        monty_m.pow(&self.d).retrieve()
    }

    pub fn sign(&self, msg: &[u8]) -> U1024 {
        // fixed for sha1 hash
        let hash: [u8; 20] = sha1(msg);
        const TARGET_BLOCK_LEN: usize = U1024::BYTES;
        let pad =
            repeat(0xFF).take(TARGET_BLOCK_LEN - (PREFIX.len() + ASN1_SHA1.len() + hash.len()));

        let plain_block: Box<[u8]> = PREFIX
            .into_iter()
            .chain(pad)
            .chain(ASN1_SHA1)
            .chain(hash)
            .collect();

        let plain_num = U1024::from_be_bytes((*plain_block).try_into().unwrap());
        assert!(plain_num < self.monty_n.modulus().get());

        let signature = MontyForm::new(&plain_num, self.monty_n).pow(&self.d);
        assert_eq!((signature * signature * signature).retrieve(), plain_num);

        signature.retrieve()
    }
}

pub fn forge_e3_sign(msg: &[u8]) -> U1024 {
    let hash: [u8; 20] = sha1(msg);
    let mut forged_block = Vec::new();
    forged_block.extend(PREFIX);
    forged_block.push(0xFF);
    forged_block.extend(ASN1_SHA1);
    forged_block.extend(hash);

    // Add garbage so that we we fill the rest of the bytes. there will be a cube that shares the non-garbage part
    forged_block.resize(U1024::BYTES, 0xFF);

    bignum_to_crypto_bigint(&num_bigint::BigUint::from_bytes_be(&forged_block).nth_root(3))
}

pub fn generate_prime_for_e(e: &U1024, bits: u32) -> U1024 {
    loop {
        let p: U1024 = crypto_primes::generate_prime(bits);
        if (p - U1024::ONE) % *e != U1024::ZERO {
            return p;
        }
    }
}

pub fn rsa_keygen() -> (PubK, PrivK) {
    let e = U1024::from(3u8);

    // each prime has half the number of bits as the size of the uint containing them
    let p: U1024 = loop {
        let p: U1024 = crypto_primes::generate_prime(U1024::BITS / 2);
        if (p - U1024::ONE) % e != U1024::ZERO {
            break p;
        }
    };
    let q: U1024 = loop {
        let q: U1024 = crypto_primes::generate_prime(U1024::BITS / 2);
        if q != p && (q - U1024::ONE) % e != U1024::ZERO {
            break q;
        }
    };

    let et = (p - U1024::ONE) * (q - U1024::ONE);
    let n = Odd::new(p * q).unwrap();
    let monty_n = MontyParams::new(dbg!(n));

    let d = e.inv_mod(&et).expect("invmod has to exist");

    (PubK { e, monty_n }, PrivK { d, monty_n })
}

pub fn rsa_toy_keygen() -> (PubK, PrivK) {
    let e = U1024::from(3u8);

    // each prime has half the number of bits as the size of the uint containing them
    let p: U1024 = U1024::from(11u8);
    let q: U1024 = U1024::from(17u8);

    let et = (p - U1024::ONE) * (q - U1024::ONE);
    let n = Odd::new(p * q).unwrap();
    let monty_n = MontyParams::new(dbg!(n));

    let d = e.inv_mod(&et).expect("invmod has to exist");

    (PubK { e, monty_n }, PrivK { d, monty_n })
}

fn crypto_bigint_to_bignum(num: &U1024) -> num_bigint::BigUint {
    num_bigint::BigUint::from_bytes_be(&num.to_be_bytes())
}

fn bignum_to_crypto_bigint(num: &num_bigint::BigUint) -> U1024 {
    assert!(num.bits() < U1024::BITS.into());
    let mut bytes = num.to_bytes_le();
    bytes.resize(U1024::BYTES, 0);
    U1024::from_le_slice(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;
    use num_traits::{Num, ops::bytes};

    #[test]
    fn test_encrypt_decript() {
        let (pubk, privk) = rsa_keygen();
        let m = U1024::from_str_radix("91201200", 10).unwrap();
        let enc = pubk.encrypt(&m);
        let dec = privk.decrypt(&enc);
        assert_eq!(m, dec);
    }

    #[test]
    fn test_toy_encrypt_decript() {
        let (pubk, privk) = rsa_toy_keygen();
        let m = U1024::from(0x39u8);
        let enc = pubk.encrypt(&m);
        let dec = privk.decrypt(&enc);
        assert_eq!(m, dec);
    }

    #[test]
    fn break_e0_broadcast() {
        let (k0, _) = rsa_keygen();
        let (k1, _) = rsa_keygen();
        let (k2, _) = rsa_keygen();

        let m = U1024::from_str_radix("1201", 10).unwrap();

        let c0 = crypto_bigint_to_bignum(&k0.encrypt(&m));
        let c1 = crypto_bigint_to_bignum(&k1.encrypt(&m));
        let c2 = crypto_bigint_to_bignum(&k2.encrypt(&m));

        let m = num_bigint::BigUint::from_bytes_be(&m.to_be_bytes());

        let n0 = crypto_bigint_to_bignum(&k0.monty_n.modulus());
        let n1 = crypto_bigint_to_bignum(&k1.monty_n.modulus());
        let n2 = crypto_bigint_to_bignum(&k2.monty_n.modulus());

        let ms0 = &n1 * &n2;
        let ms1 = &n2 * &n0;
        let ms2 = &n0 * &n1;

        let result = (&c0 * &ms0 * &ms0.modinv(&n0).unwrap())
            + (&c1 * &ms1 * &ms1.modinv(&n1).unwrap())
            + (&c2 * &ms2 * &ms2.modinv(&n2).unwrap());

        let n012 = n0 * n1 * n2;

        let root = (result % n012).nth_root(3);

        assert_eq!(m, root);
    }

    #[test]
    fn sign() {
        let msg = b"hi mom";
        let (pubk, privk) = rsa_keygen();

        let signature = privk.sign(msg);
        assert!(pubk.check_sign(msg, signature));

        let bad_signature = signature + U1024::ONE;
        assert!(!pubk.check_sign(msg, bad_signature));
    }

    #[test]
    fn forge_sign() {
        let msg = b"hi mom";
        let (pubk, _) = rsa_keygen();

        let signature = forge_e3_sign(msg);
        assert!(pubk.check_sign(msg, signature));
    }
}
