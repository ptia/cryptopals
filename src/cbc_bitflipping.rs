use anyhow::Error;
use lazy_static::lazy_static;

use crate::{
    aes_cbc::{self, IV_0, aes_128_cbc_decrypt, aes_128_cbc_encrypt},
    buf_fmt::buf_fmt,
};

lazy_static! {
    static ref SECRET_KEY: [u8; aes_cbc::BLOCK_SIZE] = rand::random();
}

const PREFIX: &[u8; 32] = b"comment1=cooking%20MCs;userdata=";
const POSTFIX: &[u8] = b";comment2=%20like%20a%20pound%20of%20bacon";
const ADMIN_KEY: &[u8; 12] = b";admin=true;";

fn create_token(userdata: &[u8]) -> Box<[u8]> {
    let data_filtered = userdata
        .into_iter()
        .copied()
        .filter(|&c| c != b';' && c != b'=');

    let token_plain: Box<[u8]> = PREFIX
        .into_iter()
        .copied()
        .chain(data_filtered)
        .chain(POSTFIX.into_iter().copied())
        .collect();

    aes_128_cbc_encrypt(&token_plain, &SECRET_KEY, &IV_0).unwrap()
}

fn is_admin(token: &[u8]) -> Result<bool, Error> {
    let token_decrypted = aes_128_cbc_decrypt(token, &SECRET_KEY, &IV_0)?;
    println!("{}", buf_fmt(&token_decrypted));
    Ok(token_decrypted
        .windows(ADMIN_KEY.len())
        .any(|slice| slice == ADMIN_KEY))
}

#[cfg(test)]
mod tests {
    use crate::buf_fmt;

    use super::*;

    #[test]
    fn test_admin() {
        let token_plain: Box<[u8]> = PREFIX
            .into_iter()
            .chain(b"none;admin=true")
            .chain(POSTFIX)
            .copied()
            .collect();
        let token = aes_128_cbc_encrypt(&token_plain, &SECRET_KEY, &IV_0).unwrap();
        assert!(is_admin(&token).unwrap());
    }

    #[test]
    fn test_trivial_inject() {
        let token = create_token(b"none;admin=true");
        assert!(!is_admin(&token).unwrap());
    }

    #[test]
    fn bitflip_injection() {
        // I am relying on the fact that the prefix is already 16-aligned and that ADMIN_KEY.len() <16
        let token = create_token(&vec![0; 16]);
        assert!(!is_admin(&token).unwrap());

        let to_flip = POSTFIX.iter().zip(ADMIN_KEY).map(|(b1, b2)| b1 ^ b2);
        assert!(to_flip.len() < 16);

        let mut admin_token = token.clone();

        for (target, source) in admin_token[32..].iter_mut().zip(to_flip) {
            *target ^= source;
        }

        assert!(is_admin(&admin_token).unwrap());
    }
}
