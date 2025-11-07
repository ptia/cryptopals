#![feature(iter_collect_into)]

use cryptopals::{aes_ctr::aes_128_ctr_enc_dec, base64::read_base64_lines};
use itertools::izip;
use rand::random;

type KeyGuess = [Option<u8>];

fn encrypt_lines() -> Box<[Box<[u8]>]> {
    let key = random();
    let nonce = 0;

    read_base64_lines("assets/19.txt")
        .iter()
        .map(|msg| aes_128_ctr_enc_dec(&msg, &key, nonce))
        .collect()
}

fn encrypt_my_lines() -> Box<[Box<[u8]>]> {
    let key = random();
    let nonce = 0;

    vec![
        &b"and the beat goes on"[..],
        &b"lets get this party going"[..],
        &b"new yooork concreete"[..],
        &b"hey mr DJ put the music on"[..],
    ]
    .iter()
    .map(|msg| aes_128_ctr_enc_dec(&msg, &key, nonce))
    .collect()
}

fn apply_crib(key_stream: &mut KeyGuess, enc_msgs: &[&[u8]], pos: (usize, usize), crib: &[u8]) {
    let (msg_i, char_i) = pos;
    for (k, e, c) in izip!(&mut key_stream[char_i..], &enc_msgs[msg_i][char_i..], crib) {
        let new_k = e ^ c;
        if let Some(k) = k {
            assert_eq!(*k, new_k, "trying to overwrite key");
        }
        *k = Some(new_k);
    }
}

fn print_decrypted(key_stream: &KeyGuess, enc_msgs: &[&[u8]]) {
    for (msg_i, msg) in enc_msgs.iter().enumerate() {
        let mut dec = String::new();
        for (msg_b, key_b) in msg.iter().zip(key_stream) {
            if let Some(key_b) = key_b {
                let dec_b = msg_b ^ key_b;
                if dec_b.is_ascii() {
                    dec.push(char::from(dec_b));
                } else {
                    return;
                }
            }
        }
        println!("{msg_i:#02} {dec}");
    }
}

pub fn break_ctr_with_cribs(enc_msgs: &[&[u8]]) {
    let stream_len = enc_msgs.iter().map(|msg| msg.len()).max().unwrap();

    let mut key_stream = vec![None; stream_len];
    // First crib was found by trying "the" everywhere in the first line and seeing where the other lines made sense
    apply_crib(&mut key_stream, enc_msgs, (0, 10), b" the");
    apply_crib(&mut key_stream, enc_msgs, (13, 10), b"where ");
    apply_crib(&mut key_stream, enc_msgs, (5, 10), b"meaning");
    apply_crib(&mut key_stream, enc_msgs, (7, 10), b"ningless");
    apply_crib(&mut key_stream, enc_msgs, (5, 9), b" meaningless ");
    apply_crib(&mut key_stream, enc_msgs, (32, 9), b"ne most bitter ");
    apply_crib(&mut key_stream, enc_msgs, (3, 8), b"th-century house");
    apply_crib(&mut key_stream, enc_msgs, (24, 8), b" our winged horse");
    apply_crib(&mut key_stream, enc_msgs, (7, 7), b"meaningless words,");
    apply_crib(&mut key_stream, enc_msgs, (21, 5), b"young and beautiful,");
    apply_crib(&mut key_stream, enc_msgs, (3, 4), b"teenth-century houses");
    apply_crib(&mut key_stream, enc_msgs, (38, 0), b"transformed utterly:");
    // I realised I can just specify the part of the crib that I care about
    apply_crib(&mut key_stream, enc_msgs, (20, 22), b"than ");
    apply_crib(&mut key_stream, enc_msgs, (04, 25), b"of ");
    apply_crib(&mut key_stream, enc_msgs, (33, 24), b"heart");
    apply_crib(&mut key_stream, enc_msgs, (20, 27), b"hers");
    apply_crib(&mut key_stream, enc_msgs, (04, 31), b" head");
    apply_crib(&mut key_stream, enc_msgs, (37, 33), b"turn,");

    let missing = key_stream.iter().copied().filter(Option::is_none).count();
    dbg!(missing);

    print_decrypted(&key_stream, enc_msgs);
}

pub fn main() {
    let enc_msgs = encrypt_lines();
    let enc_msgs: Box<_> = enc_msgs.iter().map(|msg| msg.as_ref()).collect();
    break_ctr_with_cribs(&enc_msgs);
}
