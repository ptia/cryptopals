use std::fs;

use base64::{Engine, prelude::BASE64_STANDARD};

fn sextet_to_base64(sextet: u8) -> char {
    (match sextet {
        0..=25 => b'A' + sextet,
        26..=51 => b'a' + (sextet - 26),
        52..=61 => b'0' + (sextet - 52),
        62 => b'+',
        63 => b'/',
        _ => panic!("not a sextet"),
    }) as char
}

fn combine_into_sextet(top: u8, bottom: u8, bits_from_top: u8) -> u8 {
    assert!(bits_from_top <= 6);
    let bits_from_bottom = 6 - bits_from_top;
    let top_mask = (1u8 << bits_from_top) - 1;
    let top_in_place = (top & top_mask) << bits_from_bottom;
    let bottom_in_place = (bottom as u16 >> (8 - bits_from_bottom)) as u8;
    top_in_place + bottom_in_place
}

fn combine_into_base64(top: Option<u8>, bottom: Option<u8>, bits_from_top: u8) -> char {
    if let Some(top) = top {
        sextet_to_base64(combine_into_sextet(top, bottom.unwrap_or(0), bits_from_top))
    } else {
        '='
    }
}

pub fn format_base64(bytes: &[u8]) -> Box<str> {
    bytes
        .chunks(3)
        .map(|chunk| {
            let mut bytes = chunk.into_iter();
            let b1 = bytes.next().copied();
            let b2 = bytes.next().copied();
            let b3 = bytes.next().copied();
            [
                combine_into_base64(Some(0), b1, 0),
                combine_into_base64(b1, b2, 2),
                combine_into_base64(b2, b3, 4),
                combine_into_base64(b3, Some(0), 6),
            ]
        })
        .flatten()
        .collect()
}

pub fn read_base64_lines(filename: &str) -> Vec<Vec<u8>> {
    let file_content = fs::read_to_string(filename).unwrap();
    file_content
        .lines()
        .map(|line| BASE64_STANDARD.decode(line).unwrap())
        .collect()
}

pub fn read_base64(filename: &str) -> Vec<u8> {
    let mut file_content = fs::read_to_string(filename).unwrap();
    file_content.retain(|c| !c.is_ascii_whitespace());
    BASE64_STANDARD.decode(file_content).unwrap()
}

#[cfg(test)]
mod tests {
    use crate::hex_bytes::parse_hex_bytes;

    use super::*;

    #[test]
    fn test_sextet_to_base64() {
        assert_eq!(sextet_to_base64(22), 'W');
        assert_eq!(sextet_to_base64(39), 'n');
        assert_eq!(sextet_to_base64(54), '2');
        assert_eq!(sextet_to_base64(62), '+');
        assert_eq!(sextet_to_base64(63), '/');
    }

    #[test]
    fn test_combine_into_sextet() {
        let top = 0b01001101;
        let bottom = 0b01100001;
        assert_eq!(combine_into_sextet(top, bottom, 3), 0b101011);
        assert_eq!(combine_into_sextet(top, bottom, 0), 0b011000);
        assert_eq!(combine_into_sextet(top, bottom, 6), 0b001101);
    }

    #[test]
    fn provided_test() {
        let str_hex = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d";
        let str_base64 = "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t";
        let bytes = parse_hex_bytes(str_hex);
        assert_eq!(*format_base64(&bytes.unwrap()), *str_base64);
    }

    #[test]
    fn test_padding() {
        // Source: wikipedia
        assert_eq!(*format_base64(b"light w"), *"bGlnaHQgdw==");
        assert_eq!(*format_base64(b"light wo"), *"bGlnaHQgd28=");
        assert_eq!(*format_base64(b"light wor"), *"bGlnaHQgd29y");
    }
}
