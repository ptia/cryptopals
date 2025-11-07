use std::{
    cmp::Ordering,
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader},
};

use counter::Counter;
use itertools::Itertools;
use lazy_static::lazy_static;

fn get_english_freqs() -> HashMap<char, f32> {
    let text = File::open("assets/big.txt").expect("sample text not found");
    let buf_reader = BufReader::new(text);
    let mut counter: Counter<char> = Counter::new();
    for line in buf_reader.lines() {
        line.unwrap().chars().collect_into(&mut counter);
    }
    let counter_total = counter.total::<usize>() as f32;
    counter
        .into_map()
        .into_iter()
        .map(|(char, count)| (char, (count as f32) / counter_total))
        .collect()
}

pub fn score_text(text: &str) -> f32 {
    let text_counter: Counter<_> = text.chars().collect();
    let mut loss = 0.0;
    let total = text_counter.total::<usize>() as f32;
    for (&c, &expected_f) in ENGLISH_FREQS.iter() {
        let actual_f = (text_counter[&c] as f32) / total;
        let char_loss = (expected_f - actual_f).powi(2);
        loss += char_loss;
    }
    -loss.sqrt()
}

lazy_static! {
    static ref ENGLISH_FREQS: HashMap<char, f32> = get_english_freqs();
}

pub fn hammming<'a, 'b>(
    m1: impl IntoIterator<Item = &'a u8>,
    m2: impl IntoIterator<Item = &'b u8>,
) -> u32 {
    let m1 = m1.into_iter();
    let m2 = m2.into_iter();
    m1.zip(m2).map(|(b1, b2)| (b1 ^ b2).count_ones()).sum()
}

pub fn has_duplicate_blocks(enc: &[u8]) -> bool {
    for (i, chunk1) in enc.chunks(16).enumerate() {
        for chunk2 in enc[16 * (i + 1)..].chunks(16) {
            if chunk1 == chunk2 {
                return true;
            }
        }
    }
    return false;
}

lazy_static! {
    pub static ref SORTED_BYTES: [u8; 256] = get_sorted_bytes();
}

fn get_sorted_bytes() -> [u8; 256] {
    (0u8..=255)
        .sorted_by(|&b1, &b2| match (b1.is_ascii(), b2.is_ascii()) {
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => Ordering::Equal,
            (true, true) => {
                let b1_freq = ENGLISH_FREQS.get(&(b1 as char)).unwrap_or(&0.0);
                let b2_freq = ENGLISH_FREQS.get(&(b2 as char)).unwrap_or(&0.0);
                b1_freq.total_cmp(b2_freq)
            }
        })
        .rev()
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}
