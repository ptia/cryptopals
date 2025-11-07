use std::iter::repeat;

use base64::{Engine, prelude::BASE64_STANDARD};
use lazy_static::lazy_static;

use crate::{aes_ecb::aes_128_ecb_encrypt, text_scorer::SORTED_BYTES};

lazy_static! {
    static ref SECRET_DATA: &'static[u8] = BASE64_STANDARD.decode("Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK").unwrap().leak();
    static ref SECRET_KEY: &'static[u8] = rand::random_iter().take(16).collect::<Vec<u8>>().leak();
}

fn unknown_encrypter(custom: &[u8]) -> Box<[u8]> {
    let data: Box<[u8]> = custom
        .iter()
        .cloned()
        .chain(SECRET_DATA.into_iter().cloned())
        .collect();

    aes_128_ecb_encrypt(&data, &SECRET_KEY).unwrap()
}

fn known_encrypter(custom: &[u8]) -> Box<[u8]> {
    let data: Box<[u8]> = custom
        .iter()
        .cloned()
        .chain(b"yellow submarines".into_iter().cloned())
        .collect();

    aes_128_ecb_encrypt(&data, &SECRET_KEY).unwrap()
}

fn detect_block_and_pad_size<O: AsRef<[u8]>>(mut enc_f: impl FnMut(&[u8]) -> O) -> (usize, usize) {
    let mut probe_pad = Vec::new();
    loop {
        let enc_probe_len = enc_f(&probe_pad).as_ref().len();
        probe_pad.push(b'*');
        let delta_len = enc_f(&probe_pad).as_ref().len() - enc_probe_len;
        if delta_len > 0 {
            return (delta_len, probe_pad.len());
        }
    }
}

fn decrypt<O: AsRef<[u8]>>(
    mut enc_f: impl FnMut(&[u8]) -> O,
    block_size: usize,
    pad_size: usize,
) -> Option<Box<[u8]>> {
    let enc_bytes = enc_f(&[]).as_ref().len();
    let mut decrypted = Vec::with_capacity(enc_bytes);
    for block_i in 0.. {
        let block_range = block_i * block_size..(block_i + 1) * block_size;
        for _ in 0..block_size {
            let mut probe: Vec<u8> = repeat(b'?')
                .take(block_size * (block_i + 1) - decrypted.len() - 1)
                .collect();
            let short_probe_enc = enc_f(&probe);

            probe.extend(decrypted.iter().cloned());
            probe.push(b'?');

            let decrypted_byte = SORTED_BYTES.into_iter().find(|&b| {
                *probe.last_mut().expect("probe cant be empty") = b;
                let byte_probe_enc = enc_f(&probe);

                byte_probe_enc.as_ref()[block_range.clone()]
                    == short_probe_enc.as_ref()[block_range.clone()]
            })?;

            decrypted.push(decrypted_byte);

            if decrypted.len() + pad_size == enc_bytes {
                return Some(decrypted.into_boxed_slice());
            }
        }
    }
    unreachable!();
}

#[cfg(test)]
mod tests {
    use crate::{
        buf_fmt::buf_fmt,
        ecb_cbc_oracle::{Aes128Mode, detect_aes_mode},
    };

    use super::*;

    #[test]
    fn test_decrypt() {
        let enc_f = unknown_encrypter;
        let (block_size, pad_size) = detect_block_and_pad_size(enc_f);
        assert_eq!(block_size, 16);
        let mode = detect_aes_mode(enc_f, block_size);
        assert_eq!(mode, Aes128Mode::Ecb);
        let decrypted = decrypt(enc_f, block_size, pad_size).unwrap();
        println!("{}", buf_fmt(&decrypted));
        assert_eq!(decrypted.as_ref(), SECRET_DATA.as_ref());
    }
}
