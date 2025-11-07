use lazy_static::lazy_static;
use num_bigint::BigUint;
use num_traits::{Num, One, Zero};
use openssl::sha::sha1;
use rand::random_range;

#[derive(Clone)]
pub struct Params {
    p: BigUint,
    q: BigUint,
    g: BigUint,
}

#[derive(Clone)]
pub struct PubK {
    y: BigUint,
    params: Params,
}

#[derive(Clone)]
pub struct PrivK {
    x: BigUint,
    params: Params,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    r: BigUint,
    s: BigUint,
}

lazy_static!{
        static ref PARAMS :Params = Params{ p: BigUint::from_str_radix(
            "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1", 16,
        )
        .unwrap(),
        q: BigUint::from_str_radix("f4f47f05794b256174bba6e9b396a7707e563c5b", 16).unwrap(),
        g: BigUint::from_str_radix(
            "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c887892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291", 16,
        )
        .unwrap()};
}

pub fn generate_keypair() -> (PubK, PrivK) {
    let params = PARAMS.clone();
    let x = random_range(BigUint::one()..(&params.q - BigUint::one()));
    let y = params.g.modpow(&x, &params.p);
    (
        PubK {
            y,
            params: params.clone(),
        },
        PrivK { x, params },
    )
}

pub fn sign(privk: &PrivK, msg: &[u8]) -> (Signature, BigUint) {
    let hash = BigUint::from_bytes_be(&sha1(msg));
    let q = &privk.params.q;
    loop {
        let k = random_range(BigUint::one()..(q - BigUint::one()));
        if let Some(sign) = sign_with_k(&k, &hash, privk) {
            return (sign, k);
        }
    }
}

pub fn verify(pubk: &PubK, signature: &Signature, msg: &[u8]) -> bool {
    let q = &pubk.params.q;
    let p = &pubk.params.p;
    let g = &pubk.params.g;
    let hash = BigUint::from_bytes_be(&sha1(msg));
    let w = &signature.s.modinv(q).expect("s != 0 checked by sign");
    let u1 = (&hash * w) % q;
    let u2 = (&signature.r * w) % q;
    let v = (g.modpow(&u1, p) * pubk.y.modpow(&u2, p)) % p % q;
    v == signature.r
}

fn sign_with_k(k: &BigUint, h: &BigUint, privk: &PrivK) -> Option<Signature> {
    let p = &privk.params.p;
    let q = &privk.params.q;
    let g = &privk.params.g;
    let x = &privk.x;
    let r = g.modpow(&k, p) % q;
    if &r == &BigUint::zero() {
        return None;
    }
    let s = (k.modinv(&q).expect("k != 0") * (h + x * &r)) % q;
    if s == BigUint::zero() {
        return None;
    }
    Some(Signature { r, s })
}

fn x_from_k(k: &BigUint, h: &BigUint, signature: &Signature, params: &Params) -> BigUint {
    let r_inv = signature
        .r
        .modinv(&params.q)
        .expect("r != 0 (checked in sign)");
    let q = &params.q;
    ((q + &signature.s * k - h) * r_inv) % q
}

fn brute_force_private_key(params: &Params, signature: &Signature, msg: &[u8]) -> PrivK {
    let q = &params.q;
    let p = &params.p;
    let g = &params.g;
    let hash = BigUint::from_bytes_be(&sha1(msg));
    let mut privk = PrivK {
        x: BigUint::zero(),
        params: params.clone(),
    };
    // Restrict the search space (6.43 tells us k < 2^16)
    // This is not feasable for full-entropy, normal k
    for k in 1u16..u16::MAX {
        let k = BigUint::from(k);
        let x = x_from_k(&k, &hash, signature, params);
        privk.x = x;
        if let Some(recon_s) = sign_with_k(&k, &hash, &privk)
            && recon_s == *signature
        {
            return privk;
        }
    }
    unreachable!("one k should work")
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::hex_bytes::parse_hex_bytes;

    use super::*;

    #[test]
    fn test_sign() {
        let msg = b"For those that envy a MC it can be hazardous to your health
So be friendly, a matter of life and death, just like a etch-a-sketch
";
        let (pubk, privk) = generate_keypair();
        let (signature, _) = sign(&privk, msg);
        assert!(verify(&pubk, &signature, msg))
    }

    #[test]
    #[ignore = "slow"]
    fn privk_from_low_entropy_k() {
        let msg = b"For those that envy a MC it can be hazardous to your health
So be friendly, a matter of life and death, just like a etch-a-sketch
";
        let hash = sha1(msg);
        assert_eq!(
            hash,
            *parse_hex_bytes("d2d0714f014a9784047eaeccf956520045c45265").unwrap()
        );
        let signature = Signature {
            r: BigUint::from_str_radix("548099063082341131477253921760299949438196259240", 10)
                .unwrap(),
            s: BigUint::from_str_radix("857042759984254168557880549501802188789837994940", 10)
                .unwrap(),
        };

        let privk = brute_force_private_key(&PARAMS, &signature, msg);
        let privk_str = privk.x.to_str_radix(16);
        let privk_hash = sha1(privk_str.as_bytes());
        let expected_privk_hash =
            parse_hex_bytes("0954edd5e0afe5542a4adf012611a91912a3ec16").unwrap();
        assert_eq!(privk_hash, *expected_privk_hash);
    }

    #[test]
    fn privk_from_repeated_k() {
        let r = BigUint::from_str("1105520928110492191417703162650245113664610474875").unwrap();
        let s1 = BigUint::from_str("1267396447369736888040262262183731677867615804316").unwrap();
        let s2 = BigUint::from_str("1021643638653719618255840562522049391608552714967").unwrap();
        let h1 = BigUint::from_str_radix("a4db3de27e2db3e5ef085ced2bced91b82e0df19", 16).unwrap();
        let h2 = BigUint::from_str_radix("d22804c4899b522b23eda34d2137cd8cc22b9ce8", 16).unwrap();

        let signature1 = Signature { r, s: s1.clone() };

        let q = &PARAMS.q;
        let k = ((q + &h1 % q - &h2 % q) * (q + s1 % q - &s2 % q).modinv(q).unwrap()) % q;
        let x = x_from_k(&k, &h1, &signature1, &PARAMS);

        let privk_str = x.to_str_radix(16);
        let privk_hash = sha1(privk_str.as_bytes());
        let expected_privk_hash =
            parse_hex_bytes("ca8f6f7c66fa362d40760d135b763eb8527d3d52").unwrap();
        assert_eq!(privk_hash, *expected_privk_hash);
    }
}
