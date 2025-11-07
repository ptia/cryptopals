use num_bigint::BigUint;

pub fn is_pkcs_compliant(m: &BigUint, byte_size: usize) -> bool {
    let bytes = m.to_bytes_be();
    (bytes.len() + 1) == byte_size
        && bytes[0] == 0x02
        && bytes.iter().position(|b| *b == 0x00).map(|p| p > 8) == Some(true)
}

pub fn pkcs_pad(m: &[u8], byte_size: usize) -> BigUint {
    assert!(m.len() <= byte_size - 11);

    let start = vec![0x00, 0x02];
    let pad = vec![0xAB; byte_size - 3 - m.len()]; // Not actually random

    BigUint::from_bytes_be(&[start.as_slice(), pad.as_slice(), &[0x00], m].concat())
}

pub fn pkcs_unpad(m: &BigUint) -> Option<Box<[u8]>> {
    let bytes = m.to_bytes_be();
    let prefix_end = bytes.iter().position(|b| *b == 0x00)?;
    Some(bytes[prefix_end + 1..].into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs() {
        let data = b"hello";
        let byte_size = 16;
        let padded = pkcs_pad(data, byte_size);
        assert!(is_pkcs_compliant(&padded, byte_size));
        let unpdadded = pkcs_unpad(&padded).unwrap();
        assert_eq!(*unpdadded, *data);
    }
}
