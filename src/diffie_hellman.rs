use std::io;

use lazy_static::lazy_static;
use num_bigint::{BigUint, RandBigInt};
use num_traits::Num;

use crate::{
    aes_cbc,
    sha1::{Hasher as _, Sha1Hasher},
};

lazy_static! {
    static ref P: BigUint = BigUint::from_str_radix("ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff", 16).unwrap();
    static ref G: BigUint = BigUint::from(2u8);
}

pub struct HalfKey {
    pvk: BigUint,
    pbk: BigUint,
    p: BigUint,
    g: BigUint,
}

// This is sent over the wire
#[derive(serde::Serialize, serde::Deserialize)]

pub struct PubKey {
    pub pbk: BigUint,
    pub p: BigUint,
    pub g: BigUint,
}

type SharedKey = BigUint;

impl HalfKey {
    pub fn generate_custom(p: &BigUint, g: &BigUint) -> Self {
        let pvk = rand::rng().random_biguint_below(&p);
        let pbk = g.modpow(&pvk, &p);
        Self {
            pvk,
            pbk,
            p: p.clone(),
            g: g.clone(),
        }
    }

    pub fn generate_mnist() -> Self {
        Self::generate_custom(&P, &G)
    }

    pub fn pub_key(&self) -> PubKey {
        PubKey {
            pbk: self.pbk.clone(),
            p: self.p.clone(),
            g: self.g.clone(),
        }
    }

    pub fn generate_shk(self, other: PubKey) -> SharedKey {
        assert_eq!(self.p, other.p);
        assert_eq!(self.g, other.g);
        other.pbk.modpow(&self.pvk, &P)
    }

    pub fn handshake<S: io::Read + io::Write>(self, stream: &mut S) -> anyhow::Result<SharedKey> {
        // Send our pubk
        bincode::serde::encode_into_std_write(self.pub_key(), stream, bincode::config::standard())?;

        // Receive their pubk
        let peer_pubk = bincode::serde::decode_from_std_read(stream, bincode::config::standard())?;

        // Combine into session key
        let shk = self.generate_shk(peer_pubk);

        Ok(shk)
    }
}

pub fn aes_key_from_shk(shk: &SharedKey) -> [u8; aes_cbc::BLOCK_SIZE] {
    *Sha1Hasher::hash(&shk.to_bytes_be()).split_array_ref().0
}

// This is sent over the wire
#[derive(serde::Serialize, serde::Deserialize)]
struct EncMsg {
    msg: Box<[u8]>,
    iv: [u8; aes_cbc::BLOCK_SIZE],
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net, thread};

    use num_traits::Zero;

    use crate::aes_cbc::{aes_128_cbc_decrypt, aes_128_cbc_encrypt};

    #[test]
    fn same_shk_generated() {
        let hk_a = HalfKey::generate_mnist();
        let pbk_a = hk_a.pub_key();

        let hk_b = HalfKey::generate_mnist();
        let pbk_b = hk_b.pub_key();

        let shk_a = hk_a.generate_shk(pbk_b);
        let shk_b = hk_b.generate_shk(pbk_a);
        assert_eq!(shk_a, shk_b);
    }

    #[test]
    fn tcp_dh_echo() {
        let server_addr = "127.0.0.1:8080";

        // Create server listener now and move it to the server to avoid trying to connect before it's listening.
        let server_listener = net::TcpListener::bind(server_addr).expect("server tcp fail");

        let thread_server = thread::spawn(move || {
            let (mut stream, _addr) = server_listener.accept().expect("server accept err");

            // Generate the half-key.
            let half_key = HalfKey::generate_mnist();

            // Handshake to get shared key.
            let shk = half_key
                .handshake(&mut stream)
                .expect("server handshake fail");

            let aes_key = aes_key_from_shk(&shk);

            // Receive, decode and decrypt the msg
            let msg: EncMsg =
                bincode::serde::decode_from_std_read(&mut stream, bincode::config::standard())
                    .expect("echo decode fail");
            let msg = aes_128_cbc_decrypt(&msg.msg, &aes_key, &msg.iv).expect("msg decrypt fail");

            // Encrypt, encode and send the echo
            let iv = rand::random();
            let echo = aes_128_cbc_encrypt(&msg, &aes_key, &iv).expect("echo encrypt fail");
            let echo = EncMsg { msg: echo, iv };
            bincode::serde::encode_into_std_write(&echo, &mut stream, bincode::config::standard())
                .expect("msg encode err");
        });

        let mut tcp_stream = net::TcpStream::connect(server_addr).expect("client tcp fail");

        // Generate the half-key.
        let half_key = HalfKey::generate_mnist();

        // Handshake to get shared key.
        let shk = half_key
            .handshake(&mut tcp_stream)
            .expect("client handshake fail");
        let aes_key = aes_key_from_shk(&shk);

        let msg = b"echooo";

        // Encrypt, encode and send the msg
        let iv = rand::random();
        let msg_enc = aes_128_cbc_encrypt(msg, &aes_key, &iv).unwrap();
        let msg_enc = EncMsg { msg: msg_enc, iv };
        bincode::serde::encode_into_std_write(
            &msg_enc,
            &mut tcp_stream,
            bincode::config::standard(),
        )
        .expect("msg encode err");

        // Receive, decode and decrypt the echo
        let echo: EncMsg =
            bincode::serde::decode_from_std_read(&mut tcp_stream, bincode::config::standard())
                .expect("echo decode fail");
        let echo = aes_128_cbc_decrypt(&echo.msg, &aes_key, &echo.iv).expect("echo decrypt fail");

        assert_eq!(*echo, *msg);

        thread_server.join().expect("join err");
    }

    #[test]
    fn tcp_dh_echo_mitm() {
        let server_addr = "127.0.0.1:8082";
        let mitm_addr = "127.0.0.1:8083";

        // Create server listener now and move it to the server to avoid trying to connect before it's listening.
        let server_listener = net::TcpListener::bind(server_addr).expect("server tcp fail");
        let mitm_listener = net::TcpListener::bind(mitm_addr).expect("mitm tcp fail");

        let server_thread = thread::spawn(move || {
            let (mut stream, _addr) = server_listener.accept().expect("server accept err");

            // Generate the half-key.
            let half_key = HalfKey::generate_mnist();

            // Handshake to get shared key.
            let shk = half_key
                .handshake(&mut stream)
                .expect("server handshake fail");

            let aes_key = aes_key_from_shk(&shk);

            // Receive, decode and decrypt the msg
            let msg: EncMsg =
                bincode::serde::decode_from_std_read(&mut stream, bincode::config::standard())
                    .expect("echo decode fail");
            let msg = aes_128_cbc_decrypt(&msg.msg, &aes_key, &msg.iv).expect("msg decrypt fail");

            // Encrypt, encode and send the echo
            let iv = rand::random();
            let echo = aes_128_cbc_encrypt(&msg, &aes_key, &iv).expect("echo encrypt fail");
            let echo = EncMsg { msg: echo, iv };
            bincode::serde::encode_into_std_write(&echo, &mut stream, bincode::config::standard())
                .expect("msg encode err");
        });

        let mitm_thread = thread::spawn(move || {
            let (mut client_stream, _addr) =
                mitm_listener.accept().expect("mitm client accept err");
            let mut server_stream =
                net::TcpStream::connect(server_addr).expect("mitm server connect err");

            let mut client_pubk: PubKey = bincode::serde::decode_from_std_read(
                &mut client_stream,
                bincode::config::standard(),
            )
            .expect("client pubk mitm decode err");
            // Replace the public key with P
            client_pubk.pbk = client_pubk.p.clone();

            // send injected client pubk to serever
            bincode::serde::encode_into_std_write(
                &client_pubk,
                &mut server_stream,
                bincode::config::standard(),
            )
            .expect("mitm client pubk inj err");

            let mut server_pubk: PubKey = bincode::serde::decode_from_std_read(
                &mut server_stream,
                bincode::config::standard(),
            )
            .expect("server pubk mitm decode err");
            // Replace the public key with P
            server_pubk.pbk = server_pubk.p.clone();

            // send injected server pubk to client
            bincode::serde::encode_into_std_write(
                &server_pubk,
                &mut client_stream,
                bincode::config::standard(),
            )
            .expect("mitm client pubk inj err");

            // We know shk is 0 since we injected pubk = p = 0 (mod p)
            let shk = BigUint::zero();
            let aes_key = aes_key_from_shk(&shk);

            // Relay messages
            let client_msg: EncMsg = bincode::serde::decode_from_std_read(
                &mut client_stream,
                bincode::config::standard(),
            )
            .expect("mitm client msg decode err");
            let dec_client_msg = aes_128_cbc_decrypt(&client_msg.msg, &aes_key, &client_msg.iv)
                .expect("mitm decr err");
            assert_eq!(*b"echooo", *dec_client_msg);
            bincode::serde::encode_into_std_write(
                &client_msg,
                &mut server_stream,
                bincode::config::standard(),
            )
            .expect("mitm cl->srv fwd err");

            let server_msg: EncMsg = bincode::serde::decode_from_std_read(
                &mut server_stream,
                bincode::config::standard(),
            )
            .expect("mitm client msg decode err");
            let dec_server_msg = aes_128_cbc_decrypt(&server_msg.msg, &aes_key, &server_msg.iv)
                .expect("mitm decr err");
            assert_eq!(*b"echooo", *dec_server_msg);
            bincode::serde::encode_into_std_write(
                &server_msg,
                &mut client_stream,
                bincode::config::standard(),
            )
            .expect("mitm srv->cln fwd err");
        });

        let mut tcp_stream = net::TcpStream::connect(mitm_addr).expect("client tcp fail");

        // Generate the half-key.
        let half_key = HalfKey::generate_mnist();

        // Handshake to get shared key.
        let shk = half_key
            .handshake(&mut tcp_stream)
            .expect("client handshake fail");
        let aes_key = aes_key_from_shk(&shk);

        let msg = b"echooo";

        // Encrypt, encode and send the msg
        let iv = rand::random();
        let msg_enc = aes_128_cbc_encrypt(msg, &aes_key, &iv).unwrap();
        let msg_enc = EncMsg { msg: msg_enc, iv };
        bincode::serde::encode_into_std_write(
            &msg_enc,
            &mut tcp_stream,
            bincode::config::standard(),
        )
        .expect("msg encode err");

        // Receive, decode and decrypt the echo
        let echo: EncMsg =
            bincode::serde::decode_from_std_read(&mut tcp_stream, bincode::config::standard())
                .expect("echo decode fail");
        let echo = aes_128_cbc_decrypt(&echo.msg, &aes_key, &echo.iv).expect("echo decrypt fail");

        assert_eq!(*echo, *msg);

        server_thread.join().expect("join err");
        mitm_thread.join().expect("join err");
    }
}
