use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]

pub enum ParseHexError {
    #[error("not an ascii string")]
    NotAscii,
    #[error("odd number of nibbles")]
    OddNibbleCount,
    #[error("hex parse error for some byte")]
    ParseIntError,
}

pub fn parse_hex_bytes(src: &str) -> Result<Box<[u8]>, ParseHexError> {
    if !src.is_ascii() {
        return Err(ParseHexError::NotAscii);
    }

    let (chunks, remainder) = src.as_bytes().as_chunks();

    if !remainder.is_empty() {
        return Err(ParseHexError::OddNibbleCount);
    }

    chunks
        .into_iter()
        .map(|byte_str: &[u8; 2]| {
            let byte_str =
                str::from_utf8(byte_str).expect("str is ascii so all bytes should be valid utf8");
            u8::from_str_radix(byte_str, 16).ok()
        })
        .collect::<Option<_>>()
        .ok_or(ParseHexError::ParseIntError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_bytes_good() {
        let str_hex = "feedc0fe";
        let bytes = parse_hex_bytes(str_hex);
        assert_eq!(*bytes.unwrap(), [0xfe, 0xed, 0xc0, 0xfe]);
    }

    #[test]
    fn parse_hex_bytes_notascii() {
        assert_eq!(parse_hex_bytes("0é"), Err(ParseHexError::NotAscii));
    }

    #[test]
    fn parse_hex_bytes_odd_nibbles() {
        assert_eq!(parse_hex_bytes("0fe"), Err(ParseHexError::OddNibbleCount));
    }

    #[test]
    fn parse_hex_bytes_invalid_hex() {
        assert_eq!(parse_hex_bytes("0fez"), Err(ParseHexError::ParseIntError));
    }
}
