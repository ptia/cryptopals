use cryptopals::{
    aes_ctr::aes_128_ctr_enc_dec, base64::read_base64_lines,
    single_byte_cypher::break_single_byte_xor,
};
use rand::random;

fn encrypt_truncate_lines() -> Box<[Box<[u8]>]> {
    let key = random();
    let nonce = 0;

    let lines = read_base64_lines("assets/20.txt");
    let shortest_len = lines.iter().map(Vec::len).min().unwrap();

    lines
        .iter()
        .map(|msg| aes_128_ctr_enc_dec(&msg[..shortest_len], &key, nonce))
        .collect()
}

fn break_ctr_statistically(enc_msgs: &[&[u8]]) {
    // all enc_msgs have the same length

    let len = enc_msgs[0].len();

    let mut plain = vec![String::new(); len];

    for i in 0..len {
        let col: Box<[u8]> = enc_msgs.iter().copied().map(|msg| msg[i]).collect();
        let (col_plain, _, _) = break_single_byte_xor(&col).expect("could not be broken");
        for (msg, char) in plain.iter_mut().zip(col_plain.chars()) {
            msg.push(char);
        }
    }

    for msg in plain {
        println!("{msg}");
    }
}

pub fn main() {
    let enc_msgs = encrypt_truncate_lines();
    let enc_msgs: Box<_> = enc_msgs.iter().map(|msg| msg.as_ref()).collect();
    break_ctr_statistically(&enc_msgs);
}
