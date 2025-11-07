use crate::text_scorer::score_text;

fn single_byte_cypher<'a>(
    src: impl IntoIterator<Item = &'a u8>,
    key: u8,
) -> impl Iterator<Item = u8> {
    src.into_iter().map(move |b| b ^ key)
}

pub fn break_single_byte_xor(msg: &[u8]) -> Option<(Box<str>, u8, f32)> {
    let mut best_result = None;
    for key in 0u8..=0xFF {
        let decoded: Box<[u8]> = single_byte_cypher(msg, key).collect();
        if let Ok(decoded) = str::from_utf8(&decoded) {
            let score = score_text(decoded);
            best_result = match best_result {
                old @ Some((_, _, old_score)) if old_score >= score => old,
                _ => Some((decoded.into(), key, score)),
            }
        }
    }
    best_result
}

#[cfg(test)]
mod tests {

    use std::{fs::File, io::BufRead};

    use crate::hex_bytes::parse_hex_bytes;

    use super::*;

    #[test]
    fn decode_message() {
        let encoded =
            parse_hex_bytes("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")
                .unwrap();
        let decoded = break_single_byte_xor(&encoded).unwrap().0;
        assert_eq!(*decoded, *"Cooking MC's like a pound of bacon");
    }

    #[test]
    fn decode_file() {
        let file = File::open_buffered("assets/4.txt").unwrap();
        let best_line = file
            .lines()
            .filter_map(|line| {
                let line = parse_hex_bytes(&line.unwrap()).unwrap();
                break_single_byte_xor(&line)
            })
            .max_by(|l1, l2| l1.2.total_cmp(&l2.2))
            .unwrap()
            .0;
        assert_eq!(*best_line, *"Now that the party is jumping\n");
    }
}
