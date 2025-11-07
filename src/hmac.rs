use crate::sha1::Hasher;

pub struct Sha256Hasher {}

impl Hasher for Sha256Hasher {
    const BLOCK_SIZE: usize = 64;

    const HASH_SIZE: usize = 32;

    fn hash(msg: &[u8]) -> [u8; Self::HASH_SIZE] {
        openssl::sha::sha256(msg)
    }
}

pub fn hmac<H: Hasher>(key: &[u8], msg: &[u8]) -> [u8; H::HASH_SIZE]
where
    [(); H::BLOCK_SIZE]:,
{
    let block_sized_key: [u8; H::BLOCK_SIZE] = compute_block_sized_key::<H>(key);

    let o_key_pad = block_sized_key.map(|b| b ^ 0x5c);
    let i_key_pad = block_sized_key.map(|b| b ^ 0x36);

    let i_hash = H::hash(&[&i_key_pad, msg].concat());

    H::hash(&[o_key_pad.as_ref(), &i_hash].concat())
}

fn compute_block_sized_key<H: Hasher>(key: &[u8]) -> [u8; H::BLOCK_SIZE]
where
    [(); H::HASH_SIZE]:,
{
    assert!(H::HASH_SIZE < H::BLOCK_SIZE);
    let mut key = Vec::from(key);
    if key.len() > H::BLOCK_SIZE {
        key = H::hash(&key).into();
    }
    if key.len() < H::BLOCK_SIZE {
        key.resize(H::BLOCK_SIZE, 0);
    }
    key.try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use crate::sha1::Sha1Hasher;

    use super::*;

    #[test]
    fn known_hmac_sha1() {
        let hmac = hmac::<Sha1Hasher>(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            hmac,
            [
                0xde, 0x7c, 0x9b, 0x85, 0xb8, 0xb7, 0x8a, 0xa6, 0xbc, 0x8a, 0x7a, 0x36, 0xf7, 0x0a,
                0x90, 0x70, 0x1c, 0x9d, 0xb4, 0xd9
            ]
        );
    }

    #[test]
    fn known_hmac_sha256() {
        let hmac = hmac::<Sha256Hasher>(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            hmac,
            [
                0xf7, 0xbc, 0x83, 0xf4, 0x30, 0x53, 0x84, 0x24, 0xb1, 0x32, 0x98, 0xe6, 0xaa, 0x6f,
                0xb1, 0x43, 0xef, 0x4d, 0x59, 0xa1, 0x49, 0x46, 0x17, 0x59, 0x97, 0x47, 0x9d, 0xbc,
                0x2d, 0x1a, 0x3c, 0xd8
            ]
        );
    }
}
