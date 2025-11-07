#![feature(iter_array_chunks)]
#![feature(file_buffered)]
#![feature(iter_collect_into)]
#![feature(slice_as_array)]
#![feature(ascii_char)]
#![feature(wrapping_int_impl)]
#![feature(generic_const_exprs)]
#![feature(int_roundings)]
#![feature(uint_bit_width)]
#![feature(trait_alias)]
#![feature(split_array)]

pub mod aes_cbc;
pub mod aes_ctr;
pub mod aes_ecb;
pub mod base64;
pub mod buf_fmt;
pub mod cbc_bitflipping;
pub mod cbc_key_as_iv;
pub mod cbc_padding_oracle;
pub mod ctr_seek;
pub mod diffie_hellman;
pub mod dsa;
pub mod ecb_cbc_oracle;
pub mod ecb_cut_and_paste;
pub mod ecb_decryption_harder;
pub mod ecb_decryption_simple;
pub mod hex_bytes;
pub mod hmac;
pub mod mt19937;
pub mod mt19937_cloner;
pub mod pkcs7;
pub mod random_word;
pub mod repeating_key_xor;
pub mod rsa;
pub mod rsa_parity_oracle;
pub mod secret_prefix_sha1_mac;
pub mod sha1;
pub mod single_byte_cypher;
pub mod srp;
pub mod text_scorer;
pub mod xor;
