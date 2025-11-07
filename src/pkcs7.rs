use itertools::Itertools;
use std::iter;
use thiserror::Error;

#[derive(Error, Debug)]
#[error("Invalid padding detected")]

pub struct InvalidPad;

pub fn pkcs7_unpad_in_place(data: &mut Vec<u8>) -> Result<(), InvalidPad> {
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > data.len() {
        return Err(InvalidPad);
    }
    let pad_range = (data.len() - pad_len)..;
    let mut pad = data.drain(pad_range);
    if !pad.all_equal() {
        return Err(InvalidPad);
    }
    Ok(())
}

pub fn pkcs7_pad(data: &[u8], block_length: usize) -> Box<[u8]> {
    let mut vec = Vec::from(data);
    pkcs7_pad_in_place(&mut vec, block_length);
    vec.into()
}

pub fn pkcs7_pad_in_place(data: &mut Vec<u8>, block_length: usize) {
    let mut pad_len = block_length - data.len() % block_length;
    if pad_len == 0 {
        pad_len = block_length;
    }
    data.extend(iter::repeat_n(pad_len as u8, pad_len));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provided_test() {
        let mut block = Vec::from(b"YELLOW SUBMARINE");
        pkcs7_pad_in_place(&mut block, 20);
        assert_eq!(block, b"YELLOW SUBMARINE\x04\x04\x04\x04");
    }

    #[test]
    fn already_aligned() {
        let mut block = Vec::from(b"YELLOW SUBMARINE");
        pkcs7_pad_in_place(&mut block, 16);
        assert_eq!(
            block,
            b"YELLOW SUBMARINE\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10"
        );
    }

    #[test]
    fn valid_unpad() {
        let mut data = Vec::from(b"YELLOW SUBMARINE\x04\x04\x04\x04");
        assert!(pkcs7_unpad_in_place(&mut data).is_ok());
        assert_eq!(data, b"YELLOW SUBMARINE");
    }

    #[test]
    fn invalid_unpad() {
        let mut data = Vec::from(b"YELLOW SUBMARINE\x04\x04\x04");
        assert!(pkcs7_unpad_in_place(&mut data).is_err());

        let mut data = Vec::from(b"Y\x04");
        assert!(pkcs7_unpad_in_place(&mut data).is_err());
    }
}
