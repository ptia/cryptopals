use std::iter::repeat;

use base64::{Engine, prelude::BASE64_STANDARD};
use lazy_static::lazy_static;

use crate::{
    aes_ecb::aes_128_ecb_encrypt,
    buf_fmt::{buf_fmt, buf_fmt_blocks},
    text_scorer::{SORTED_BYTES, has_duplicate_blocks},
};

lazy_static! {
    static ref SECRET_DATA: &'static[u8] = BASE64_STANDARD.decode("Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK").unwrap().leak();
    static ref SECRET_PREFIX: &'static[u8] = rand::random_iter().take(rand::random_range(0..=30)).collect::<Vec<u8>>().leak();
    static ref SECRET_KEY: &'static[u8] = rand::random_iter().take(16).collect::<Vec<u8>>().leak();
}

fn unknown_encrypter(custom: &[u8]) -> Box<[u8]> {
    let data: Box<[u8]> = SECRET_PREFIX
        .iter()
        .chain(custom)
        .chain(*SECRET_DATA)
        .cloned()
        .collect();

    aes_128_ecb_encrypt(&data, &SECRET_KEY).unwrap()
}

fn submarine_encrypter(custom: &[u8]) -> Box<[u8]> {
    let data: Box<[u8]> = b"we all live"
        .iter()
        .chain(custom)
        .chain(b"in a yellow submarine")
        .cloned()
        .collect();

    println!("{}", buf_fmt_blocks(&data, 16));

    aes_128_ecb_encrypt(&data, &SECRET_KEY).unwrap()
}

fn known_encrypter(custom: &[u8], prefix_len: usize, secret_len: usize) -> Box<[u8]> {
    let data: Box<[u8]> = (b'a'..=b'z')
        .cycle()
        .take(prefix_len)
        .chain(custom.iter().cloned())
        .chain((b'A'..=b'Z').cycle().take(secret_len))
        .collect();

    aes_128_ecb_encrypt(&data, &SECRET_KEY).unwrap()
}

fn find_consecutive_duplicates(data: &[u8], block_size: usize) -> Option<usize> {
    for (i, two_chunks) in data.windows(block_size * 2).enumerate().step_by(block_size) {
        let chunk1 = &two_chunks[..block_size];
        let chunk2 = &two_chunks[block_size..];
        if chunk1 == chunk2 {
            return Some(i);
        }
    }
    None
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

fn detect_prefix_size<O: AsRef<[u8]>>(
    mut enc_f: impl FnMut(&[u8]) -> O,
    block_size: usize,
) -> Option<usize> {
    let mut probe = Vec::new();
    for _ in 0..block_size * 3 {
        if let Some(duplicate_i) = find_consecutive_duplicates(enc_f(&probe).as_ref(), block_size) {
            return Some(duplicate_i - (probe.len() % block_size));
        }
        probe.push(b'#');
    }
    None
}

fn decrypt<O: AsRef<[u8]>>(
    mut enc_f: impl FnMut(&[u8]) -> O,
    block_size: usize,
    prefix_size: usize,
    pad_size: usize,
) -> Option<Box<[u8]>> {
    let secret_len = enc_f(&[]).as_ref().len() - prefix_size - pad_size;
    let mut decrypted = Vec::with_capacity(secret_len);
    let prefix_pad: Box<[u8]> = repeat(b'#')
        .take(block_size - (prefix_size % block_size))
        .collect();
    for block_i in 0.. {
        let block_range = (prefix_size + prefix_pad.len() + block_i * block_size)
            ..(prefix_size + prefix_pad.len() + (block_i + 1) * block_size);
        for _ in 0..block_size {
            let mut probe: Vec<u8> = prefix_pad
                .iter()
                .copied()
                .chain(repeat(b'?').take(block_size * (block_i + 1) - decrypted.len() - 1))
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

            if decrypted.len() == secret_len {
                return Some(decrypted.into_boxed_slice());
            }
        }
    }
    unreachable!();
}

#[cfg(test)]
mod tests {

    use super::*;
    #[test]
    fn test_detect_normal_fn() {
        let (block_size, pad_size) = detect_block_and_pad_size(|b| known_encrypter(b, 11, 17));
        assert_eq!(block_size, 16);
        assert_eq!(pad_size, 4);

        let prefix_size = detect_prefix_size(|b| known_encrypter(b, 11, 17), block_size).unwrap();
        assert_eq!(prefix_size, 11);
    }

    #[test]
    fn test_detect_no_prefix_aligned_postfix() {
        let (block_size, pad_size) = detect_block_and_pad_size(|b| known_encrypter(b, 0, 16));
        assert_eq!(block_size, 16);
        assert_eq!(pad_size, 16);

        let prefix_size = detect_prefix_size(|b| known_encrypter(b, 0, 16), block_size).unwrap();
        assert_eq!(prefix_size, 0);
    }

    #[test]
    fn test_detect_aligned_prefix_aligned_postfix() {
        let (block_size, pad_size) = detect_block_and_pad_size(|b| known_encrypter(b, 32, 16));
        assert_eq!(block_size, 16);
        assert_eq!(pad_size, 16);

        let prefix_size = detect_prefix_size(|b| known_encrypter(b, 32, 16), block_size).unwrap();
        assert_eq!(prefix_size, 32);
    }

    #[test]
    fn test_decrypt() {
        let enc_f = unknown_encrypter;
        let (block_size, pad_size) = detect_block_and_pad_size(enc_f);
        let prefix_size = detect_prefix_size(enc_f, block_size).unwrap();
        let decrypted = decrypt(enc_f, block_size, prefix_size, pad_size).unwrap();
        assert_eq!(decrypted.as_ref(), SECRET_DATA.as_ref());
    }
}
