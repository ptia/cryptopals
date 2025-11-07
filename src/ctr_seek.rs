use itertools::izip;

use crate::aes_ctr::generate_key_stream;

pub fn ctr_edit(cipher: &mut [u8], key: &[u8; 16], nonce: u64, offset: usize, newtext: &[u8]) {
    let key_stream = generate_key_stream(key.clone(), nonce);
    let key_stream = key_stream.skip(offset);
    for (c, d, k) in izip!(cipher[offset..].iter_mut(), newtext.iter(), key_stream) {
        *c = d ^ k;
    }
}

#[cfg(test)]
mod tests {
    use crate::{aes_ctr::aes_128_ctr_enc_dec, base64::read_base64, xor::xor};

    use super::*;

    #[test]
    fn break_ctr_with_edit() {
        let data = read_base64("assets/7.txt");
        let key: [u8; 16] = rand::random();
        let nonce = 0xFEEDBEEF;

        let cipher = aes_128_ctr_enc_dec(&data, &key, nonce);

        let mut cipher_cpy = cipher.clone();
        ctr_edit(&mut cipher_cpy, &key, nonce, 0, &vec![0; cipher.len()]);
        // ciper_cpy now just has the keystream

        // plain = ciper_cpy (= key) ^ cipher
        xor(&mut cipher_cpy, &cipher);

        assert_eq!(*cipher_cpy, *data);
    }
}
