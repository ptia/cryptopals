use anyhow::Error;

use crate::{
    aes_ecb::{aes_128_decrypt_block, aes_128_encrypt_block},
    pkcs7::{pkcs7_pad_in_place, pkcs7_unpad_in_place},
    xor::xor,
};

pub const BLOCK_SIZE: usize = 16;

pub const IV_0: [u8; BLOCK_SIZE] = [0; 16];

pub fn aes_128_cbc_encrypt(
    dec: &[u8],
    key: &[u8; BLOCK_SIZE],
    iv: &[u8; BLOCK_SIZE],
) -> Result<Box<[u8]>, Error> {
    // Copy and pad the plaintext
    let mut plain = Vec::from(dec);
    pkcs7_pad_in_place(&mut plain, 16);

    // Allocate ciphertext
    let mut enc = Vec::with_capacity(plain.len());

    let mut last_enc_block = iv;
    for plain_block in plain.as_chunks_mut::<BLOCK_SIZE>().0 {
        xor(plain_block, last_enc_block);
        enc.extend(aes_128_encrypt_block(plain_block, key)?);
        last_enc_block = enc[enc.len() - 16..]
            .try_into()
            .expect("enc has > 16 bytes");
    }

    Ok(enc.into())
}

pub fn aes_128_cbc_decrypt_no_unpad(
    enc: &[u8],
    key: &[u8; BLOCK_SIZE],
    iv: &[u8; BLOCK_SIZE],
) -> Box<[u8]> {
    assert_eq!(enc.len() % 16, 0);

    let mut dec = Vec::with_capacity(enc.len());

    let mut last_enc_block = iv;
    for enc_block in enc.as_chunks().0 {
        let mut dec_block =
            aes_128_decrypt_block(enc_block, key).expect("decrypt single block cant fail");
        xor(&mut dec_block, last_enc_block);
        dec.extend(dec_block);
        last_enc_block = enc_block;
    }

    dec.into()
}

pub fn aes_128_cbc_decrypt(
    enc: &[u8],
    key: &[u8; BLOCK_SIZE],
    iv: &[u8; BLOCK_SIZE],
) -> Result<Box<[u8]>, Error> {
    assert_eq!(enc.len() % 16, 0);

    let mut dec = Vec::with_capacity(enc.len());

    let mut last_enc_block = iv;
    for enc_block in enc.as_chunks().0 {
        let mut dec_block = aes_128_decrypt_block(enc_block, key)?;
        xor(&mut dec_block, last_enc_block);
        dec.extend(dec_block);
        last_enc_block = enc_block;
    }
    pkcs7_unpad_in_place(&mut dec)?;

    Ok(dec.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{aes_ecb::aes_128_decrypt_block, base64::read_base64};

    #[test]
    fn decrypt_beginning_with_ecb() {
        let encrypted = &read_base64("assets/10.txt")[..16];

        let decrypted = aes_128_decrypt_block(encrypted, b"YELLOW SUBMARINE").unwrap();
        let decrypted = str::from_utf8(&decrypted).unwrap();
        assert_eq!(decrypted, "I'm back and I'm");
    }

    #[test]
    fn provided_test() {
        let encrypted = read_base64("assets/10.txt");

        let decrypted = aes_128_cbc_decrypt(&encrypted, b"YELLOW SUBMARINE", &IV_0).unwrap();
        let decrypted = str::from_utf8(&decrypted).unwrap();
        assert!(
            decrypted.contains("Play that funky music white boy"),
            "Decrypted text:\n {decrypted}"
        );
    }
}
