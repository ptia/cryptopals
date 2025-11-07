use crate::sha1::{self, Hasher};

pub fn secret_prefix_sha1_mac(msg: &[u8], key: &[u8]) -> [u8; 20] {
    let hash_in = [key, msg].concat();
    sha1::Sha1Hasher::hash(&hash_in)
}

pub fn append_to_secret_prefix_sha1_mac(
    msg: &[u8],
    mac: &[u8; 20],
    to_append: &[u8],
    verify_oracle: impl Fn(&[u8], &[u8; 20]) -> bool,
) -> (Box<[u8]>, [u8; 20]) {
    for key_len in 0..100 {
        let glue_padding = sha1::generate_pad(msg.len() + key_len);
        let new_msg = [msg, &glue_padding, to_append].concat();

        // To get the new MAC we must generate the padding as if we were hashing the whole (key || msg || glue_padding || to_append).
        // But the mac should only come from the new bits of the msg: (to_append || new_msg_padding), without adding any more padding.
        let new_msg_padding = sha1::generate_pad(key_len + new_msg.len());
        let to_hash = [to_append, &new_msg_padding].concat();

        let new_mac = sha1::Sha1State::extend_hash(mac).hash_no_padding(&to_hash);
        if verify_oracle(&new_msg, &new_mac) {
            return (new_msg.into(), new_mac);
        }
    }
    unreachable!("One should succeed");
}

#[cfg(test)]
mod tests {
    use crate::random_word::random_word;

    use super::*;

    #[test]
    fn changing_message_breaks_mac() {
        let key = b"hello";
        let mut msg = Vec::from(b"this is not a test");
        let mac1 = secret_prefix_sha1_mac(&msg, key);
        msg[0] = b'T';
        let mac2 = secret_prefix_sha1_mac(&msg, key);
        assert_ne!(mac1, mac2);
    }

    #[test]
    fn break_secret_prefix_sha1_mac() {
        let key = random_word();
        let key = key.as_bytes();
        let original_msg =
            b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
        let original_mac = secret_prefix_sha1_mac(original_msg, key);

        let verify = |msg: &[u8], mac: &[u8; 20]| &secret_prefix_sha1_mac(msg, key) == mac;

        let to_append = b";admin=true";
        let (forged_msg, forged_mac) =
            append_to_secret_prefix_sha1_mac(original_msg, &original_mac, to_append, verify);

        assert!(forged_msg.ends_with(to_append));
        assert!(verify(&forged_msg, &forged_mac));
    }
}
