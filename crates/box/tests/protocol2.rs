//! Protocol batch 2: vmess (aes-128-gcm AEAD header + masked chunks)
//! and shadowsocks 2022-blake3 (aes-128/256-gcm, chacha20-poly1305,
//! extended identity headers) through sing-box JSON -> mixed -> echo.
//! Servers are minimal self-implementations of the official wire formats
//! (sing-vmess client.go/protocol.go, shadowaead_2022/protocol.go).

use aes_gcm::aead::{Aead, KeyInit};
use sha2::Digest as _;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use singbox::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn socks5_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(30), s.read_exact(&mut out))
        .await
        .expect("echo timeout")
        .unwrap();
    out
}

async fn run_config(outbound_json: String) -> u16 {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let options = option::parse(&config).unwrap();
    let engine = Engine::new(options);
    engine.start_inbounds().await.unwrap()["in"].port()
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---- VMess server (security aes-128-gcm, alter_id 0) ----

fn hmac_sha256(key: &[u8], data: &[u8], hash: impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&hash(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = kb.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer: Vec<u8> = kb.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&ih);
    hash(&outer)
}

fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut layers: Vec<Vec<u8>> = vec![b"VMess AEAD KDF".to_vec(), salt.as_bytes().to_vec()];
    for p in path {
        layers.push(p.to_vec());
    }
    fn digest(layers: &[Vec<u8>], data: &[u8]) -> [u8; 32] {
        if layers.len() == 1 {
            return hmac_sha256(&layers[0], data, |d| sha2::Sha256::digest(d).into());
        }
        let (outer, inner) = layers.split_last().unwrap();
        hmac_sha256(outer, data, |d| digest(inner, d))
    }
    digest(&layers, key)
}

fn md5(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    md5::Md5::digest(data).into()
}

async fn vmess_server(uuid: [u8; 16]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut key_buf = uuid.to_vec();
                key_buf.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
                let key = md5(&key_buf);
                let mut auth_id = [0u8; 16];
                s.read_exact(&mut auth_id).await.unwrap();
                let mut len_ct = [0u8; 18];
                s.read_exact(&mut len_ct).await.unwrap();
                let mut conn_nonce = [0u8; 8];
                s.read_exact(&mut conn_nonce).await.unwrap();
                let len_key = kdf(
                    &key,
                    "VMess Header AEAD Key_Length",
                    &[&auth_id, &conn_nonce],
                );
                let len_nonce = kdf(
                    &key,
                    "VMess Header AEAD Nonce_Length",
                    &[&auth_id, &conn_nonce],
                );
                let len_pt = aes_gcm::Aes128Gcm::new((&len_key[..16]).into())
                    .decrypt(
                        (&len_nonce[..12]).into(),
                        aes_gcm::aead::Payload {
                            msg: &len_ct,
                            aad: &auth_id,
                        },
                    )
                    .unwrap();
                let header_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                let mut header_ct = vec![0u8; header_len + 16];
                s.read_exact(&mut header_ct).await.unwrap();
                let head_key = kdf(&key, "VMess Header AEAD Key", &[&auth_id, &conn_nonce]);
                let head_nonce = kdf(&key, "VMess Header AEAD Nonce", &[&auth_id, &conn_nonce]);
                let header = aes_gcm::Aes128Gcm::new((&head_key[..16]).into())
                    .decrypt(
                        (&head_nonce[..12]).into(),
                        aes_gcm::aead::Payload {
                            msg: &header_ct,
                            aad: &auth_id,
                        },
                    )
                    .unwrap();
                assert_eq!(header[0], 1, "vmess version");
                let request_nonce: [u8; 16] = header[1..17].try_into().unwrap();
                let request_key: [u8; 16] = header[17..33].try_into().unwrap();
                let response_header = header[33];
                assert_eq!(header[34], 0x01 | 0x04, "chunk stream + masking");
                assert_eq!(header[35] & 0x0F, 3, "security aes-128-gcm");
                assert_eq!(header[37], 1, "command tcp");

                let resp_key_full = sha2::Sha256::digest(request_key);
                let resp_nonce_full = sha2::Sha256::digest(request_nonce);
                let resp_key = &resp_key_full[..16];
                let resp_nonce = &resp_nonce_full[..16];
                // Response header: AEAD len + payload.
                let resp_payload = [response_header, 0, 0, 0];
                let rlen_key = kdf(resp_key, "AEAD Resp Header Len Key", &[]);
                let rlen_nonce = kdf(resp_nonce, "AEAD Resp Header Len IV", &[]);
                let rlen_ct = aes_gcm::Aes128Gcm::new((&rlen_key[..16]).into())
                    .encrypt((&rlen_nonce[..12]).into(), &4u16.to_be_bytes()[..])
                    .unwrap();
                let rhead_key = kdf(resp_key, "AEAD Resp Header Key", &[]);
                let rhead_nonce = kdf(resp_nonce, "AEAD Resp Header IV", &[]);
                let rhead_ct = aes_gcm::Aes128Gcm::new((&rhead_key[..16]).into())
                    .encrypt((&rhead_nonce[..12]).into(), &resp_payload[..])
                    .unwrap();
                s.write_all(&rlen_ct).await.unwrap();
                s.write_all(&rhead_ct).await.unwrap();

                let mut read_shake = {
                    let mut h = sha3::Shake128::default();
                    h.update(&request_nonce);
                    h.finalize_xof()
                };
                let mut write_shake = {
                    let mut h = sha3::Shake128::default();
                    h.update(resp_nonce);
                    h.finalize_xof()
                };
                let mut counter: u16 = 0;
                loop {
                    let mut len_buf = [0u8; 2];
                    if s.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let mut mask = [0u8; 2];
                    read_shake.read(&mut mask);
                    let len = (u16::from_be_bytes(len_buf) ^ u16::from_be_bytes(mask)) as usize;
                    let mut ct = vec![0u8; len];
                    if s.read_exact(&mut ct).await.is_err() {
                        return;
                    }
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&request_nonce[..12]);
                    nonce[..2].copy_from_slice(&counter.to_be_bytes());
                    let pt = aes_gcm::Aes128Gcm::new((&request_key).into())
                        .decrypt((&nonce).into(), &ct[..])
                        .unwrap();
                    // echo back
                    let mut rnonce = [0u8; 12];
                    rnonce.copy_from_slice(&resp_nonce[..12]);
                    rnonce[..2].copy_from_slice(&counter.to_be_bytes());
                    counter = counter.wrapping_add(1);
                    let rct = aes_gcm::Aes128Gcm::new(resp_key.into())
                        .encrypt((&rnonce).into(), &pt[..])
                        .unwrap();
                    let mut rmask = [0u8; 2];
                    write_shake.read(&mut rmask);
                    let rlen = (rct.len() as u16) ^ u16::from_be_bytes(rmask);
                    if s.write_all(&rlen.to_be_bytes()).await.is_err()
                        || s.write_all(&rct).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn vmess_aes128gcm_echo() {
    let uuid_str = "123e4567-e89b-12d3-a456-426614174000";
    let uuid: [u8; 16] = [
        0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40,
        0x00,
    ];
    let server = vmess_server(uuid).await;
    let mixed = run_config(format!(
        r#"{{"type":"vmess","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{uuid_str}"}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, 443, b"hello vmess").await,
        b"hello vmess"
    );
    // Bad security is a config error (official enum / NewClient).
    let err = option::parse(
        r#"{"outbounds":[{"type":"vmess","tag":"a","server":"x","server_port":443,"uuid":"u","security":"bogus"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unsupported security"), "{err}");
}

// ---- Shadowsocks 2022 server ----

enum TestCipher {
    Aes128(Box<aes_gcm::Aes128Gcm>),
    Aes256(Box<aes_gcm::Aes256Gcm>),
    ChaCha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl TestCipher {
    fn new(method: &str, key: &[u8]) -> Self {
        match method {
            "2022-blake3-aes-128-gcm" => {
                Self::Aes128(Box::new(aes_gcm::Aes128Gcm::new(key.into())))
            }
            "2022-blake3-aes-256-gcm" => {
                Self::Aes256(Box::new(aes_gcm::Aes256Gcm::new(key.into())))
            }
            _ => Self::ChaCha(Box::new(chacha20poly1305::ChaCha20Poly1305::new(
                key.into(),
            ))),
        }
    }
    fn encrypt(&self, counter: u64, pt: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&counter.to_le_bytes());
        match self {
            Self::Aes128(c) => c.encrypt((&nonce).into(), pt).unwrap(),
            Self::Aes256(c) => c.encrypt((&nonce).into(), pt).unwrap(),
            Self::ChaCha(c) => c.encrypt((&nonce).into(), pt).unwrap(),
        }
    }
    fn decrypt(&self, counter: u64, ct: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&counter.to_le_bytes());
        match self {
            Self::Aes128(c) => c.decrypt((&nonce).into(), ct).unwrap(),
            Self::Aes256(c) => c.decrypt((&nonce).into(), ct).unwrap(),
            Self::ChaCha(c) => c.decrypt((&nonce).into(), ct).unwrap(),
        }
    }
}

fn session_key(psk: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let mut material = psk.to_vec();
    material.extend_from_slice(salt);
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
    hasher.update(&material);
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

async fn read_chunk(s: &mut TcpStream, cipher: &TestCipher, counter: &mut u64) -> Option<Vec<u8>> {
    let mut len_ct = [0u8; 18];
    s.read_exact(&mut len_ct).await.ok()?;
    let len_pt = cipher.decrypt(*counter, &len_ct);
    *counter += 1;
    let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    let mut body_ct = vec![0u8; len + 16];
    s.read_exact(&mut body_ct).await.ok()?;
    let body = cipher.decrypt(*counter, &body_ct);
    *counter += 1;
    Some(body)
}

fn write_chunk(cipher: &TestCipher, counter: &mut u64, data: &[u8]) -> Vec<u8> {
    let mut out = cipher.encrypt(*counter, &(data.len() as u16).to_be_bytes());
    *counter += 1;
    out.extend_from_slice(&cipher.encrypt(*counter, data));
    *counter += 1;
    out
}

async fn ss2022_server(method: &'static str, psks: Vec<Vec<u8>>) -> u16 {
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let psks = psks.clone();
            tokio::spawn(async move {
                let mut salt = vec![0u8; key_len];
                if s.read_exact(&mut salt).await.is_err() {
                    return;
                }
                // Extended identity headers: verify each decrypts to
                // blake3(next psk)[:16].
                if psks.len() > 1 {
                    for i in 0..psks.len() - 1 {
                        let mut header = [0u8; 16];
                        s.read_exact(&mut header).await.unwrap();
                        let mut material = vec![0u8; key_len * 2];
                        material[..key_len].copy_from_slice(&psks[i]);
                        material[key_len..].copy_from_slice(&salt);
                        let mut hasher =
                            blake3::Hasher::new_derive_key("shadowsocks 2022 identity subkey");
                        hasher.update(&material);
                        let mut subkey = vec![0u8; key_len];
                        hasher.finalize_xof().fill(&mut subkey);
                        use aes::cipher::{BlockDecrypt, KeyInit as _};
                        let mut block = header;
                        match key_len {
                            16 => aes::Aes128::new((&subkey[..]).into())
                                .decrypt_block((&mut block).into()),
                            _ => aes::Aes256::new((&subkey[..]).into())
                                .decrypt_block((&mut block).into()),
                        }
                        assert_eq!(block, blake3::hash(&psks[i + 1]).as_bytes()[..16]);
                    }
                }
                let dec =
                    TestCipher::new(method, &session_key(psks.last().unwrap(), &salt, key_len));
                // SIP022: fixed/variable headers are single AEAD
                // messages (nonce 0/1); app chunks start at 2.
                let mut fixed_ct = vec![0u8; 11 + 16];
                s.read_exact(&mut fixed_ct).await.unwrap();
                let fixed = dec.decrypt(0, &fixed_ct);
                assert_eq!(fixed[0], 0, "header type client");
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                let mut variable_ct = vec![0u8; var_len + 16];
                s.read_exact(&mut variable_ct).await.unwrap();
                let variable = dec.decrypt(1, &variable_ct);
                assert_eq!(variable.len(), var_len);
                let mut counter = 2u64;
                // Response: salt + fixed chunk + variable chunk.
                let resp_salt = vec![9u8; key_len];
                let enc = TestCipher::new(
                    method,
                    &session_key(psks.last().unwrap(), &resp_salt, key_len),
                );
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut resp_fixed = vec![1u8];
                resp_fixed.extend_from_slice(&now.to_be_bytes());
                resp_fixed.extend_from_slice(&salt);
                resp_fixed.extend_from_slice(&0u16.to_be_bytes());
                let mut ecounter = 2u64;
                let mut out = resp_salt;
                out.extend_from_slice(&enc.encrypt(0, &resp_fixed));
                out.extend_from_slice(&enc.encrypt(1, &[]));
                if s.write_all(&out).await.is_err() {
                    return;
                }
                while let Some(body) = read_chunk(&mut s, &dec, &mut counter).await {
                    let frame = write_chunk(&enc, &mut ecounter, &body);
                    if s.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shadowsocks2022_all_methods_echo() {
    for (method, key_len) in [
        ("2022-blake3-aes-128-gcm", 16usize),
        ("2022-blake3-aes-256-gcm", 32),
        ("2022-blake3-chacha20-poly1305", 32),
    ] {
        let psk: Vec<u8> = (0..key_len as u8).collect();
        let server = ss2022_server(method, vec![psk.clone()]).await;
        let mixed = run_config(format!(
            r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{server},"method":"{method}","password":"{}"}}"#,
            b64(&psk)
        ))
        .await;
        assert_eq!(
            socks5_echo(mixed, 443, b"hello 2022").await,
            b"hello 2022",
            "{method}"
        );
    }
    // Extended identity headers: two PSKs (aes-256).
    let psk1: Vec<u8> = (0..32u8).collect();
    let psk2: Vec<u8> = (32..64u8).collect();
    let server = ss2022_server("2022-blake3-aes-256-gcm", vec![psk1.clone(), psk2.clone()]).await;
    let mixed = run_config(format!(
        r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{server},"method":"2022-blake3-aes-256-gcm","password":"{}:{}"}}"#,
        b64(&psk1),
        b64(&psk2)
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, 443, b"hello identity").await,
        b"hello identity"
    );
}
