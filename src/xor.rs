pub fn xor(b1: &mut [u8], b2: &[u8]) {
    assert_eq!(b1.len(), b2.len());
    for (b1, b2) in b1.iter_mut().zip(b2.into_iter()) {
        *b1 ^= b2;
    }
}

pub fn xor_byte(bs: &mut [u8], byte: u8) {
    for b in bs {
        *b ^= byte;
    }
}

#[cfg(test)]
mod tests {
    use crate::{hex_bytes::parse_hex_bytes, xor::xor};

    #[test]
    fn xor_test() {
        let mut b1 = parse_hex_bytes("1c0111001f010100061a024b53535009181c").unwrap();
        let b2 = parse_hex_bytes("686974207468652062756c6c277320657965").unwrap();
        xor(&mut b1, &b2);
        assert_eq!(
            b1,
            parse_hex_bytes("746865206b696420646f6e277420706c6179").unwrap()
        );
    }
}
