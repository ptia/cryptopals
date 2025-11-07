use openssl::{
    error::ErrorStack,
    symm::{Cipher, Crypter, decrypt, encrypt},
};

pub fn aes_128_ecb_decrypt(enc: &[u8], key: &[u8]) -> Result<Box<[u8]>, ErrorStack> {
    decrypt(Cipher::aes_128_ecb(), key, None, enc).map(|v| v.into())
}

pub fn aes_128_decrypt_block(enc: &[u8], key: &[u8]) -> Result<Box<[u8]>, ErrorStack> {
    let cipher = Cipher::aes_128_ecb();
    let mut crypter = Crypter::new(cipher, openssl::symm::Mode::Decrypt, key, None)?;
    crypter.pad(false);

    let mut dec = vec![0; enc.len() + cipher.block_size()];
    let mut count = 0;

    count += crypter.update(enc, &mut dec)?;
    count += crypter.finalize(&mut dec)?;

    dec.truncate(count);

    Ok(dec.into())
}

pub fn aes_128_ecb_encrypt(plain: &[u8], key: &[u8]) -> Result<Box<[u8]>, ErrorStack> {
    encrypt(Cipher::aes_128_ecb(), key, None, plain).map(|v| v.into())
}

pub fn aes_128_encrypt_block(dec: &[u8], key: &[u8]) -> Result<Box<[u8]>, ErrorStack> {
    assert_eq!(dec.len(), 16);

    let cipher = Cipher::aes_128_ecb();
    let mut crypter = Crypter::new(cipher, openssl::symm::Mode::Encrypt, key, None)?;
    crypter.pad(false);

    let mut enc = vec![0; dec.len() + cipher.block_size()];
    let mut count = 0;

    count += crypter.update(dec, &mut enc)?;
    count += crypter.finalize(&mut enc)?;

    enc.truncate(count);

    Ok(enc.into())
}

#[cfg(test)]
mod tests {
    use std::{fs::File, io::BufRead};

    use openssl::symm::{Cipher, decrypt};

    use crate::{base64::read_base64, hex_bytes::parse_hex_bytes, text_scorer::hammming};

    #[test]
    fn decrypt_aes() {
        let encrypted = read_base64("assets/7.txt");

        let key = b"YELLOW SUBMARINE";

        let decrypted = decrypt(Cipher::aes_128_ecb(), key, None, &encrypted).unwrap();

        let decrypted = str::from_utf8(&decrypted).unwrap();

        assert!(
            decrypted.contains("Play that funky music white boy"),
            "Decrypted text:\n {decrypted}"
        );
    }

    #[test]
    fn detect_aes_ecb() {
        let file = File::open_buffered("assets/8.txt").unwrap();
        let lowest_entropy_line = file
            .lines()
            .map(|line| {
                let line = parse_hex_bytes(&line.unwrap()).unwrap();
                line.chunks(16)
                    .map(|chunk1| {
                        line.chunks(16)
                            .map(|chunk2| hammming(chunk1, chunk2))
                            .sum::<u32>()
                    })
                    .sum::<u32>()
            })
            .enumerate()
            .min_by_key(|(_, h)| *h)
            .unwrap()
            .0;
        assert_eq!(lowest_entropy_line, 132)
    }
}
