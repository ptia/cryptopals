use bincode::{
    config::standard,
    serde::{decode_from_std_read, encode_into_std_write},
};
use crypto_bigint::{
    Random, U256, U2048, Zero, impl_modulus,
    modular::{ConstMontyForm, ConstMontyParams as _},
};
use openssl::sha::{self, sha256};
use std::{collections::HashMap, fmt::Debug, io};

use crate::{
    aes_ctr,
    hmac::{Sha256Hasher, hmac},
};

type Salt = u64;
type SessionKey = [u8; 32];
type SecretsDB = HashMap<Box<str>, Account>;

type BigUint = U2048;

// The const modulo N
impl_modulus!(
    ModN,
    BigUint,
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff"
);

// Type for integers mod N
type UintModN = ConstMontyForm<ModN, { ModN::LIMBS }>;

const G: UintModN = UintModN::new(&BigUint::from_u8(2u8));
const K: UintModN = UintModN::new(&BigUint::from_u8(3u8));

struct Account {
    salt: Salt,
    verifier: UintModN,
}

struct SrpStream<S> {
    raw_stream: S,
    key_stream: Box<dyn Iterator<Item = u8>>,
}

impl<S> SrpStream<S> {
    fn new(stream: S, session_key: &SessionKey) -> Self {
        let (key, nonce) = session_key.split_array_ref();
        let nonce = u64::from_be_bytes([
            nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
        ]);
        let key_stream = Box::new(aes_ctr::generate_key_stream(key.clone(), nonce));
        Self {
            raw_stream: stream,
            key_stream,
        }
    }
}

impl<S: io::Read> io::Read for SrpStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read_bytes = self.raw_stream.read(buf)?;
        for i in 0..read_bytes {
            let key = self.key_stream.next().unwrap();
            buf[i] ^= key;
        }
        eprintln!("read {:?}", &buf[..read_bytes]);
        Ok(read_bytes)
    }
}

impl<S: io::Write> io::Write for SrpStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let buf_enc: Box<[u8]> = buf
            .iter()
            .zip(&mut self.key_stream)
            .map(|(b, k)| b ^ k)
            .collect();

        eprintln!("wrote {:?}", &buf);
        self.raw_stream.write(&buf_enc)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.raw_stream.flush()
    }
}

#[derive(Default)]
struct Server {
    accounts: HashMap<Box<str>, Account>,
}

mod msg {
    use super::*;

    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct ClientHello {
        pub(super) username: Box<str>,
        pub(super) pub_a: UintModN,
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct ServerHello {
        pub(super) salt: Salt,
        pub(super) pub_b: UintModN,
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct ClientAuth {
        pub(super) auth_tok: ClientAuthTok,
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct ServerAuth {
        pub(super) auth_tok: ServerAuthTok,
    }
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct ClientAuthTok(Box<[u8]>);
impl ClientAuthTok {
    fn compute_named(k: &SessionKey) -> Self {
        Self(hmac::<Sha256Hasher>(&k[..], b"client").into())
    }

    fn compute_salted(k: &SessionKey, salt: Salt) -> Self {
        Self(hmac::<Sha256Hasher>(&k[..], &salt.to_be_bytes()).into())
    }
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct ServerAuthTok(Box<[u8]>);
impl ServerAuthTok {
    fn compute_named(k: &SessionKey) -> Self {
        Self(hmac::<Sha256Hasher>(&k[..], b"server").into())
    }

    fn compute_salted(k: &SessionKey, salt: Salt) -> Self {
        Self(hmac::<Sha256Hasher>(&k[..], &salt.to_be_bytes()).into())
    }
}

fn compute_u(pub_a: &UintModN, pub_b: &UintModN) -> BigUint {
    let u_b = sha::sha256(
        &[
            pub_a.retrieve().to_be_bytes(),
            pub_b.retrieve().to_be_bytes(),
        ]
        .concat(),
    );
    (&U256::from_be_slice(&u_b)).into()
}

fn compute_x(salt: Salt, pwd: &[u8]) -> BigUint {
    let x_b = sha256(&[&salt.to_be_bytes(), pwd].concat());
    (&U256::from_be_slice(&x_b)).into()
}

impl Server {
    pub fn add_account(&mut self, username: &str, pwd: &[u8]) {
        let salt = rand::random();
        let verifier = {
            let x = compute_x(salt, pwd);
            G.pow(&x)
        };

        let accout = Account { salt, verifier };

        self.accounts.insert(username.into(), accout);
    }

    pub fn accept_stream<S: io::Read + io::Write>(&self, mut stream: S) -> Option<SrpStream<S>> {
        // Client hello
        let client_hello: msg::ClientHello = decode_from_std_read(&mut stream, standard()).ok()?;

        let account = self.accounts.get(&client_hello.username)?;
        let v = &account.verifier;
        let pub_a = &client_hello.pub_a;

        let priv_b = BigUint::random(&mut crypto_bigint::rand_core::OsRng);
        let pub_b = K * v + G.pow(&priv_b);
        let session_key = {
            let u = compute_u(pub_a, &pub_b);
            let s = (pub_a * v.pow(&u)).pow(&priv_b);
            sha::sha256(&s.retrieve().to_be_bytes()).into()
        };

        // Server hello
        let server_hello = msg::ServerHello {
            salt: account.salt,
            pub_b,
        };
        encode_into_std_write(server_hello, &mut stream, standard()).ok()?;

        // Client auth
        let client_auth: msg::ClientAuth = decode_from_std_read(&mut stream, standard()).ok()?;
        let expected_auth_tok = ClientAuthTok::compute_salted(&session_key, account.salt);
        if client_auth.auth_tok != expected_auth_tok {
            return None;
        }

        // Server auth
        let server_auth = msg::ServerAuth {
            auth_tok: ServerAuthTok::compute_salted(&session_key, account.salt), // with computed salted this is just an echo (server does not actually auth itself)
        };
        encode_into_std_write(server_auth, &mut stream, standard()).ok()?;

        Some(SrpStream::new(stream, &session_key))
    }
}

impl<S: io::Read + io::Write> SrpStream<S> {
    pub fn auth(mut stream: S, username: &str, pwd: &[u8]) -> Option<Self> {
        // Client hello
        let priv_a = BigUint::random(&mut crypto_bigint::rand_core::OsRng);
        let pub_a = G.pow(&priv_a);
        let client_hello = msg::ClientHello {
            username: username.into(),
            pub_a: pub_a.clone(),
        };
        encode_into_std_write(&client_hello, &mut stream, standard()).ok()?;

        // Server hello
        let server_hello: msg::ServerHello = decode_from_std_read(&mut stream, standard()).ok()?;
        let session_key = {
            let x = compute_x(server_hello.salt, pwd);
            let u = compute_u(&pub_a, &server_hello.pub_b);
            let s = (server_hello.pub_b - K * G.pow(&x)).pow(&(priv_a + u * x));
            sha::sha256(&s.retrieve().to_be_bytes()).into()
        };

        // Client auth
        let client_auth = msg::ClientAuth {
            auth_tok: ClientAuthTok::compute_salted(&session_key, server_hello.salt),
        };
        encode_into_std_write(client_auth, &mut stream, standard()).ok()?;

        // Server auth
        let server_auth: msg::ServerAuth = decode_from_std_read(&mut stream, standard()).ok()?;
        let expected_auth_tok = ServerAuthTok::compute_salted(&session_key, server_hello.salt);
        if server_auth.auth_tok != expected_auth_tok {
            return None;
        }

        Some(SrpStream::new(stream, &session_key))
    }

    // 5.37: an attacking client that sends 0 as the public key.
    // This breaks the maths on server side and makes it so that the resulting shared secret is 0 (not a function of the password)
    // So client does not need to know the password.
    pub fn break_zero_key(mut stream: S, username: &str) -> Option<Self> {
        // Client hello
        let pub_a = UintModN::zero();
        let client_hello = msg::ClientHello {
            username: username.into(),
            pub_a: pub_a.clone(),
        };
        encode_into_std_write(&client_hello, &mut stream, standard()).ok()?;

        // Server hello
        let server_hello: msg::ServerHello = decode_from_std_read(&mut stream, standard()).ok()?;
        let session_key = {
            let s = UintModN::zero();
            sha::sha256(&s.retrieve().to_be_bytes()).into()
        };

        // Client auth
        let client_auth = msg::ClientAuth {
            auth_tok: ClientAuthTok::compute_salted(&session_key, server_hello.salt),
        };
        encode_into_std_write(client_auth, &mut stream, standard()).ok()?;

        // Server auth
        let server_auth: msg::ServerAuth = decode_from_std_read(&mut stream, standard()).ok()?;
        let expected_auth_tok = ServerAuthTok::compute_salted(&session_key, server_hello.salt);
        if server_auth.auth_tok != expected_auth_tok {
            return None;
        }

        Some(SrpStream::new(stream, &session_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{net, thread, time};

    #[test]
    fn srp_over_tcp() {
        let username = "edoardo@giaimo.com";
        let pwd = b"this is the safest password";

        let mut server = Server::default();
        server.add_account(username, pwd);
        let server_addr = "127.0.0.1:9080";
        let server_listener = net::TcpListener::bind(server_addr).expect("server tcp bind fail");

        let server_thread = thread::spawn(move || {
            let (stream, _addr) = server_listener.accept().expect("server tcp accept err");

            let mut srp_stream = server.accept_stream(stream).expect("server srp accept err");

            eprintln!("server accepted");

            let name: String =
                decode_from_std_read(&mut srp_stream, standard()).expect("server srp read err");

            eprintln!("server decoded");

            let reply = format!("hello, {name}!");
            encode_into_std_write(reply, &mut srp_stream, standard())
                .expect("server srp write err");
        });

        let stream = net::TcpStream::connect(server_addr).expect("client tcp connect fail");
        let mut srp_stream = SrpStream::auth(stream, username, pwd).expect("client srp auth err");

        eprintln!("client authed");

        let name = String::from("edoardo");
        encode_into_std_write(name, &mut srp_stream, standard()).expect("client srp write err");

        eprintln!("client done writing");

        let reply: String =
            decode_from_std_read(&mut srp_stream, standard()).expect("client srp read err");
        assert_eq!(reply, "hello, edoardo!");

        server_thread.join().expect("server thread join err");
    }

    #[test]
    fn srp_zero_key() {
        let username = "edoardo@giaimo.com";
        let pwd = b"this is the safest password";

        let mut server = Server::default();
        server.add_account(username, pwd);
        let server_addr = "127.0.0.1:9090";
        let server_listener = net::TcpListener::bind(server_addr).expect("server tcp bind fail");

        let server_thread = thread::spawn(move || {
            let (stream, _addr) = server_listener.accept().expect("server tcp accept err");
            let srp_stream = server.accept_stream(stream).expect("server srp accept err");
        });

        let stream = net::TcpStream::connect(server_addr).expect("client tcp connect fail");
        let srp_stream = SrpStream::break_zero_key(stream, username).expect("client srp break err");
    }
}
