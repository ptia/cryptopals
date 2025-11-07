use std::{hash::Hash, num::Wrapping};

pub trait Hasher {
    const BLOCK_SIZE: usize; // b bytes
    const HASH_SIZE: usize; // L bytes
    fn hash(msg: &[u8]) -> [u8; Self::HASH_SIZE];
}

pub struct Sha1State {
    h: [Wrapping<u32>; 5],
}

const CHUNK_LEN: usize = 512 /*bits*/ / 8;
const HASH_SIZE: usize = 20;

pub fn generate_pad(msg_len_bytes: usize) -> Box<[u8]> {
    const U64_BYTES: usize = size_of::<u64>();

    let msg_len_bits = msg_len_bytes * 8;

    let mut pad = Vec::new();
    pad.push(0x80); // since msg is byte-aligned

    let msg_len_mod_alignment = (msg_len_bytes + pad.len()) % CHUNK_LEN;
    let pad_len = if msg_len_mod_alignment > (CHUNK_LEN - U64_BYTES) {
        CHUNK_LEN + (CHUNK_LEN - U64_BYTES) - msg_len_mod_alignment
    } else {
        (CHUNK_LEN - U64_BYTES) - msg_len_mod_alignment
    };
    let new_len = pad.len() + pad_len;
    pad.resize(new_len, 0);

    let msg_len_be: [u8; U64_BYTES] = (msg_len_bits as u64).to_be_bytes();
    pad.extend(msg_len_be);

    assert_eq!((msg_len_bytes + pad.len()) % CHUNK_LEN, 0);

    pad.into()
}

impl Sha1State {
    pub fn new() -> Self {
        Self {
            h: [
                Wrapping(0x67452301),
                Wrapping(0xEFCDAB89),
                Wrapping(0x98BADCFE),
                Wrapping(0x10325476),
                Wrapping(0xC3D2E1F0),
            ],
        }
    }

    pub fn extend_hash(hash: &[u8; HASH_SIZE]) -> Self {
        let h: Box<[Wrapping<u32>]> = hash
            .as_chunks()
            .0
            .iter()
            .map(|c| Wrapping(u32::from_be_bytes(*c)))
            .collect();

        Self {
            h: *h.into_array().unwrap(),
        }
    }

    pub fn hash(&mut self, msg: &[u8]) -> [u8; HASH_SIZE] {
        let msg_padded = [msg, &generate_pad(msg.len())].concat();
        self.hash_no_padding(&msg_padded)
    }

    // hash a message that without padding it. it must be already chunk-aligned.
    // useful to inject padding (for example simulating a different length).
    pub fn hash_no_padding(&mut self, msg: &[u8]) -> [u8; HASH_SIZE] {
        assert!(msg.len() % CHUNK_LEN == 0);

        for chunk in msg.chunks_exact(CHUNK_LEN) {
            // Break chunk into sixteen 32-bit big-endian words w[i], 0 ≤ i ≤ 15
            let mut w: Vec<Wrapping<u32>> = chunk
                .as_chunks()
                .0
                .iter()
                .map(|c| Wrapping(u32::from_be_bytes(*c)))
                .collect();
            assert_eq!(w.len(), 16);

            // Message schedule: extend the sixteen 32-bit words into eighty 32-bit words:
            for i in 16..80 {
                let new_w = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
                w.push(new_w);
            }

            let [mut a, mut b, mut c, mut d, mut e] = self.h;

            for i in 0..80 {
                let (f, k) = match i {
                    ..20 => ((b & c) | ((!b) & d), Wrapping(0x5A827999)),
                    ..40 => (b ^ c ^ d, Wrapping(0x6ED9EBA1)),
                    ..60 => ((b & c) ^ (b & d) ^ (c & d), Wrapping(0x8F1BBCDC)),
                    ..80 => (b ^ c ^ d, Wrapping(0xCA62C1D6)),
                    _ => unreachable!(),
                };
                let temp = a.rotate_left(5) + f + e + k + w[i];
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }

            self.h[0] += a;
            self.h[1] += b;
            self.h[2] += c;
            self.h[3] += d;
            self.h[4] += e;
        }

        self.h
            .map(|h| h.0.to_be_bytes())
            .concat()
            .try_into()
            .expect("5*u32 == 20*u8")
    }
}

pub struct Sha1Hasher {}

impl Hasher for Sha1Hasher {
    const BLOCK_SIZE: usize = CHUNK_LEN;
    const HASH_SIZE: usize = HASH_SIZE;

    fn hash(msg: &[u8]) -> [u8; HASH_SIZE] {
        Sha1State::new().hash(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hashes() {
        assert_eq!(
            Sha1Hasher::hash(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
            ]
        );

        assert_eq!(
            Sha1Hasher::hash(b"The quick brown fox jumps over the lazy dog"),
            [
                0x2f, 0xd4, 0xe1, 0xc6, 0x7a, 0x2d, 0x28, 0xfc, 0xed, 0x84, 0x9e, 0xe1, 0xbb, 0x76,
                0xe7, 0x39, 0x1b, 0x93, 0xeb, 0x12
            ]
        )
    }

    #[test]
    fn extend_hash() {
        let mut hasher1 = Sha1State::new();
        let hash = hasher1.hash(b"hello");
        let mut hasher2 = Sha1State::extend_hash(&hash);

        let msg = b"world";
        assert_eq!(hasher1.hash(msg), hasher2.hash(msg));
    }
}
