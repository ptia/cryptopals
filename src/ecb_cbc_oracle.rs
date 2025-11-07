use std::iter::repeat;

use enum_ext::enum_extend;

use crate::{
    aes_cbc::aes_128_cbc_encrypt, aes_ecb::aes_128_ecb_encrypt, text_scorer::has_duplicate_blocks,
};

#[enum_extend]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aes128Mode {
    Ecb,
    Cbc,
}

fn encryption_oracle(data: &[u8]) -> (Box<[u8]>, Aes128Mode) {
    // Extend the data with random 5-10 bytes before and after.
    let data: Box<[u8]> = rand::random_iter()
        .take(rand::random_range(5..=10))
        .chain(data.iter().copied())
        .chain(rand::random_iter().take(rand::random_range(5..=10)))
        .collect();

    let mode = *Aes128Mode::random();

    let enc = match mode {
        Aes128Mode::Ecb => {
            let key: Box<[u8]> = rand::random_iter().take(16).collect();
            aes_128_ecb_encrypt(&data, &key).unwrap()
        }
        Aes128Mode::Cbc => {
            let key = rand::random();
            let iv = rand::random();
            aes_128_cbc_encrypt(&data, &key, &iv).unwrap()
        }
    };

    (enc, mode)
}

pub fn detect_aes_mode<O: AsRef<[u8]>>(
    enc_f: impl FnOnce(&[u8]) -> O,
    block_size: usize,
) -> Aes128Mode {
    let probe: Box<[u8]> = repeat(b'A').take(block_size * 6).collect();
    let enc_probe = enc_f(&probe);
    if has_duplicate_blocks(enc_probe.as_ref()) {
        Aes128Mode::Ecb
    } else {
        Aes128Mode::Cbc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_mode() {
        for _ in 0..10 {
            let mut used_mode = Aes128Mode::Cbc; // Just initial value
            let detected_mode = detect_aes_mode(
                |data| {
                    let (enc, mode) = encryption_oracle(data);
                    used_mode = mode;
                    enc
                },
                16,
            );
            assert_eq!(detected_mode, used_mode);
        }
    }
}
