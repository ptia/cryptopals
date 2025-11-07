use itertools::Itertools;

use crate::{
    single_byte_cypher::break_single_byte_xor,
    text_scorer::{hammming, score_text},
};

fn rkx<'a>(msg: impl IntoIterator<Item = &'a u8>, key: &[u8]) -> impl Iterator<Item = u8> {
    msg.into_iter()
        .zip(key.into_iter().cycle())
        .map(|(m, k)| m ^ k)
}

fn keysize_loss<'a>(msg: impl IntoIterator<Item = &'a u8>, keysize: usize) -> f32 {
    let chunks = msg.into_iter().chunks(keysize);
    let mut chunks_iter = chunks.into_iter();

    let repetitions = 4;
    let mut loss = 0.0;

    for _ in 0..repetitions {
        let block1 = chunks_iter.next().unwrap();
        let block2 = chunks_iter.next().unwrap();
        loss += (hammming(block1, block2) as f32) / (keysize as f32);
    }

    loss / (repetitions as f32)
}

fn find_best_keysizes(msg: &[u8]) -> impl Iterator<Item = usize> {
    (2..=60)
        .map(|ks| (ks, keysize_loss(msg, ks)))
        .sorted_by(|(_, d1), (_, d2)| d1.total_cmp(d2))
        .map(|(s, _)| s)
}

fn break_with_keysize(msg: &[u8], keysize: usize) -> Option<Box<[u8]>> {
    (0..keysize)
        .map(|key_byte| {
            let msg_for_key_byte: Box<[u8]> =
                msg[key_byte..].iter().step_by(keysize).copied().collect();
            Some(break_single_byte_xor(&msg_for_key_byte)?.1)
        })
        .collect()
}

pub fn break_rkx(encrypted: &[u8]) -> Option<(Box<str>, Box<[u8]>)> {
    let best_keysizes = find_best_keysizes(&encrypted);

    let mut best_result: Option<(Box<str>, Box<[u8]>, f32)> = None;
    for keysize in best_keysizes.take(4) {
        if let Some(key) = break_with_keysize(&encrypted, keysize) {
            let decrypted: Box<_> = rkx(encrypted, &key).collect();
            if let Ok(decrypted) = str::from_utf8(&decrypted) {
                let score = score_text(decrypted);

                best_result = match best_result {
                    old @ Some((_, _, old_score)) if old_score >= score => old,
                    _ => Some((decrypted.into(), key, score)),
                }
            }
        }
    }

    best_result.map(|(decrypted, key, _)| (decrypted, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{base64::read_base64, hex_bytes::parse_hex_bytes};

    #[test]
    fn decrypt_file() {
        let encrypted = read_base64("assets/6.txt");

        let (decrypted, key) = break_rkx(&encrypted).unwrap();

        assert!(
            decrypted.contains("Play that funky music white boy"),
            "Decoded text:\n {decrypted}"
        );
        assert_eq!(key.as_ref(), b"Terminator X: Bring the noise");
    }

    #[test]
    fn hamming_test() {
        let dist = hammming(b"this is a test", b"wokka wokka!!!");
        assert_eq!(dist, 37);
    }

    #[test]
    fn provided_test() {
        let msg = b"Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal";
        let key = b"ICE";
        let encrypted: Box<[u8]> = rkx(msg, key).collect();
        let expected = parse_hex_bytes(
            "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f",
        ).unwrap();
        assert_eq!(*encrypted, *expected);
    }
}
