use crate::aes_ecb::aes_128_encrypt_block;

fn generate_key_block_stream(key: [u8; 16], nonce: u64) -> impl Iterator<Item = Box<[u8]>> {
    (0u64..).map(move |count| {
        let block_plain: [u8; 16] = [nonce.to_le_bytes(), count.to_le_bytes()]
            .concat()
            .try_into()
            .expect("[nonce : u64, count : u64].len() == 16 bytes");

        aes_128_encrypt_block(&block_plain, &key)
            .expect("encrypt block cant fail")
            .into()
    })
}

pub fn generate_key_stream(key: [u8; 16], nonce: u64) -> impl Iterator<Item = u8> {
    generate_key_block_stream(key, nonce).flatten()
}

pub fn aes_128_ctr_enc_dec(data: &[u8], key: &[u8; 16], nonce: u64) -> Box<[u8]> {
    let key_stream = generate_key_stream(key.clone(), nonce);
    data.into_iter()
        .zip(key_stream)
        .map(|(d, k)| d ^ k)
        .collect()
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, prelude::BASE64_STANDARD};

    use super::*;
    #[test]
    fn test_encrypt_decript() {
        let msg = b"Hello world, this is a test";
        let key = b"yellow submarine";
        let nonce = 42;
        let enc = aes_128_ctr_enc_dec(msg, key, nonce);
        let dec = aes_128_ctr_enc_dec(&enc, key, nonce);
        assert_eq!(*msg, *dec);
    }

    #[test]
    fn test_decrypt_provided() {
        let enc = "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==";
        let enc = BASE64_STANDARD.decode(enc).unwrap();
        let dec = aes_128_ctr_enc_dec(&enc, b"YELLOW SUBMARINE", 0);
        let dec = str::from_utf8(&dec).unwrap();
        assert_eq!(dec, "Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby ");
    }
}
