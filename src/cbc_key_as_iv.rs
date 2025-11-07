use crate::aes_cbc::{BLOCK_SIZE, aes_128_cbc_decrypt_no_unpad, aes_128_cbc_encrypt};

pub fn encrypt(dec: &[u8], key: &[u8; BLOCK_SIZE]) -> Box<[u8]> {
    aes_128_cbc_encrypt(dec, key, key).expect("encrypt cant fail")
}

pub fn verify(enc: &[u8], key: &[u8; BLOCK_SIZE]) -> Result<(), Box<[u8]>> {
    let dec = aes_128_cbc_decrypt_no_unpad(enc, key, key);
    if dec.iter().any(|b| *b > 127) {
        Err(dec)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rand::random;

    use crate::xor::xor;

    use super::*;

    #[test]
    fn recover_key() {
        let key: [u8; 16] = random();
        let msg = b"we all live in a big beautiful yellow submersible boat";

        let mut enc = encrypt(msg, &key);
        enc[16..32].fill(0);
        enc.copy_within(0..16, 32);

        let dec = verify(&enc, &key).expect_err("verify has to fail");

        // Decrypting enc into dec we get
        // dec[0..16] = aes^-1(enc[0..16]) ^ IV
        // dec[32..48] = aes^-1(enc[32..48]) ^ enc[16..32]
        // subbing enc[32..48] = dec[0..16] and enc[16..32] = 0
        // dec[32..48] = aes^-1(enc[0..16])
        // so IV = dec[0..16] ^ dec[32.48]

        let mut iv_recon = [0; 16];
        iv_recon.copy_from_slice(&dec[0..16]);
        xor(&mut iv_recon, &dec[32..48]);

        assert_eq!(key, iv_recon);
    }
}
