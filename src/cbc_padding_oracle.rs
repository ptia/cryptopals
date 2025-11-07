use lazy_static::lazy_static;
use rand::seq::IndexedRandom;

use crate::{
    aes_cbc::{BLOCK_SIZE, IV_0, aes_128_cbc_decrypt},
    base64::read_base64_lines,
    pkcs7::pkcs7_unpad_in_place,
    xor::{xor, xor_byte},
};

lazy_static! {
    static ref SECRET_DATA: &'static [u8] = read_base64_lines("assets/17.txt")
        .choose(&mut rand::rng())
        .unwrap()
        .clone()
        .leak();
    static ref SECRET_KEY: [u8; BLOCK_SIZE] = rand::random();
}

pub fn is_valid_padded(enc: &[u8]) -> bool {
    aes_128_cbc_decrypt(enc, &SECRET_KEY, &IV_0).is_ok()
}

pub fn decrypt_block(target: &[u8; 16], previous: &[u8; 16]) -> Box<[u8]> {
    let mut dec = Vec::new();

    'byte_loop: for expected_pad in 1..=16 {
        for flip_mask in 0..=255u8 {
            let mut enc: Box<[u8]> = previous.iter().chain(target).copied().collect();
            let mut dec_pad_flip_mask = dec.clone();
            xor_byte(&mut dec_pad_flip_mask, expected_pad as u8);
            xor(&mut enc[16 - (expected_pad - 1)..16], &dec_pad_flip_mask);
            enc[16 - expected_pad] ^= flip_mask;
            if is_valid_padded(&enc) {
                if expected_pad < 16 {
                    // Check that the previous byte is not part of the padding by changing it.
                    enc[16 - expected_pad - 1] ^= 1;
                    if !is_valid_padded(&enc) {
                        continue;
                    }
                }
                let dec_byte = expected_pad as u8 ^ flip_mask;
                dec.insert(0, dec_byte);
                continue 'byte_loop;
            }
        }
        unreachable!("at least one value of the flip mask should make this suceed")
    }
    dec.into()
}

pub fn decrypt(enc: &[u8], iv: &[u8; 16]) -> Box<[u8]> {
    let mut dec = Vec::with_capacity(enc.len());

    let mut previous = iv;
    for block in enc.as_chunks().0 {
        dec.extend(decrypt_block(block, previous));
        previous = block;
    }

    pkcs7_unpad_in_place(&mut dec).expect("decrypted must have valid padding");

    dec.into()
}

#[cfg(test)]
mod tests {
    use crate::{
        aes_cbc::aes_128_cbc_encrypt, buf_fmt::buf_fmt, cbc_padding_oracle::is_valid_padded,
    };

    use super::*;

    #[test]
    fn test_is_valid_padded() {
        let dec = b"yellow submarine";
        let enc = aes_128_cbc_encrypt(dec, &SECRET_KEY, &IV_0).unwrap();
        assert!(is_valid_padded(&enc));
    }

    #[test]
    fn decrypt_single_block() {
        let plain = b"yellow submarine";
        let enc = aes_128_cbc_encrypt(plain, &SECRET_KEY, &IV_0).unwrap();
        let enc_block = &enc[0..16].try_into().unwrap();

        let dec = decrypt_block(enc_block, &IV_0);

        assert_eq!(plain, dec.as_ref());
    }

    #[test]
    fn decrypt_all_msgs() {
        for msg in read_base64_lines("assets/17.txt") {
            let enc = aes_128_cbc_encrypt(&msg, &SECRET_KEY, &IV_0).unwrap();
            let dec = decrypt(&enc, &IV_0);
            assert_eq!(
                *msg,
                *dec,
                "{}\n NOT EQUAL TO \n{}",
                buf_fmt(&msg),
                buf_fmt(&dec)
            );
        }
    }
}
