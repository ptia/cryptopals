mod server {
    use serde::Deserialize;

    use crate::{
        aes_ecb::{aes_128_ecb_decrypt, aes_128_ecb_encrypt},
        buf_fmt::buf_fmt,
    };
    use anyhow::Result;
    use lazy_static::lazy_static;

    #[derive(Deserialize, Debug, PartialEq, Eq)]
    struct UserProfile {
        email: Box<str>,
        uid: usize,
        role: UserRole,
    }

    #[derive(Deserialize, Debug, PartialEq, Eq)]
    #[serde(rename_all = "lowercase")]
    enum UserRole {
        User,
        Admin,
    }

    lazy_static! {
        static ref SECRET_KEY: &'static [u8] =
            rand::random_iter().take(16).collect::<Vec<u8>>().leak();
    }

    pub fn token_for(email: &[u8]) -> Box<[u8]> {
        let sanitized = email.into_iter().copied().filter(|c| !b"&=".contains(c));
        let encoded: Box<[u8]> = b"email="
            .into_iter()
            .copied()
            .chain(sanitized)
            .chain(b"&uid=10&role=user".into_iter().copied())
            .collect();
        aes_128_ecb_encrypt(&encoded, &SECRET_KEY).unwrap()
    }

    pub fn is_admin(token: &[u8]) -> Result<bool> {
        let decrypted = aes_128_ecb_decrypt(token, &SECRET_KEY)?;
        println!("{}", buf_fmt(&decrypted));
        let decoded: UserProfile = serde_urlencoded::from_bytes(&decrypted)?;
        Ok(decoded.role == UserRole::Admin)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_normal_creation() {
            let tok = token_for(b"edo@gmail.com");
            let is_admin = is_admin(&tok);
            assert!(!is_admin.unwrap());
        }
    }
}

mod attacker {
    use std::iter::repeat;

    use rand::distr::{Alphanumeric, SampleString};

    use super::server::token_for;
    use crate::pkcs7::pkcs7_pad;

    fn generate_admin_block() -> Box<[u8; 16]> {
        let plain_admin_block = pkcs7_pad(b"admin", 16);
        let email: Box<[u8]> = repeat(b'A')
            .take(16 - b"email=".len())
            .chain(plain_admin_block)
            .collect();
        let tok = token_for(&email);
        tok.as_chunks().0[1].into()
    }

    fn generate_admin_tok() -> (Box<str>, Box<[u8]>) {
        let email_domain = "@gmail.com";
        let email_len = 16 - (b"email=".len() + email_domain.len() + "&uid=10&role=".len()) % 16;
        let email_len = if email_len == 0 { 16 } else { email_len };
        let mut email = Alphanumeric.sample_string(&mut rand::rng(), email_len);
        email.push_str(email_domain);
        let mut tok = token_for(email.as_bytes());
        *tok.last_chunk_mut().unwrap() = *generate_admin_block();
        (email.into(), tok)
    }

    #[cfg(test)]
    mod tests {
        use crate::ecb_cut_and_paste::server::is_admin;

        use super::*;

        #[test]
        fn test_attack() {
            let (email, tok) = generate_admin_tok();
            assert!(email.ends_with("@gmail.com"));
            assert!(is_admin(&tok).unwrap());
        }
    }
}
