//! Split from `encryption.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub(super) struct Session {
    pub(super) expire: Instant,
    pub(super) pfs_key: Vec<u8>,
    pub(super) ticket: Vec<u8>,
}

pub struct VlessEncryption {
    pub(super) keys: Vec<NfsKey>,
    pub(super) keys_bytes: Vec<Vec<u8>>,
    pub(super) hash32s: Vec<[u8; 32]>,
    pub(super) relays_length: usize,
    pub(super) xor_mode: u32,
    pub(super) seconds: u32,
    pub(super) padding_lens: Vec<[i64; 3]>,
    pub(super) padding_gaps: Vec<[i64; 3]>,
    pub(super) session: Mutex<Option<Session>>,
}

impl VlessEncryption {
    /// config.go NewClient (parsing in
    /// common::parse_vless_encryption, Builder B1).
    /// Returns Ok(None) for ""/"none".
    pub fn parse(encryption: &str) -> Result<Option<Self>, CoreError> {
        let Some(config) = common::parse_vless_encryption(encryption)? else {
            return Ok(None);
        };
        let invalid = |m: &str| msg(format!("invalid VLESS encryption: {m}"));
        let mut keys = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        for key in &config.keys_bytes {
            if key.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(key);
                keys.push(NfsKey::X25519(arr));
                relays_length += 64;
            } else {
                let key_array =
                    ml_kem::array::Array::try_from(key.as_slice()).expect("key length checked");
                EncapsulationKey768::new(&key_array)
                    .map_err(|_| invalid("invalid ML-KEM-768 encapsulation key"))?;
                keys.push(NfsKey::MlKem(key.clone()));
                relays_length += MLKEM768_CT + 32;
            }
            hash32s.push(*blake3::hash(key).as_bytes());
        }
        relays_length -= 32;
        Ok(Some(Self {
            keys,
            keys_bytes: config.keys_bytes,
            hash32s,
            relays_length,
            xor_mode: config.xor_mode,
            seconds: config.seconds,
            padding_lens: config.padding_lens,
            padding_gaps: config.padding_gaps,
            session: Mutex::new(None),
        }))
    }

    /// client.go Handshake.
    pub async fn handshake(
        self: &std::sync::Arc<Self>,
        mut stream: BoxStream,
    ) -> Result<BoxStream, CoreError> {
        let use_aes = has_aes_hw();
        let iv_and_relays = 16 + self.relays_length;
        let pfs_exchange_len = 18 + MLKEM768_EK + 32 + 16;
        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut client_hello = vec![0u8; iv_and_relays + pfs_exchange_len + padding_length];
        let iv: [u8; 16] = rand_bytes();
        client_hello[..16].copy_from_slice(&iv);
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.keys.iter().enumerate() {
            let index;
            match key {
                NfsKey::X25519(public) => {
                    let secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
                    let my_public = x25519_dalek::PublicKey::from(&secret);
                    client_hello[offset..offset + 32].copy_from_slice(my_public.as_bytes());
                    nfs_key = secret
                        .diffie_hellman(&x25519_dalek::PublicKey::from(*public))
                        .as_bytes()
                        .to_vec();
                    index = 32;
                }
                NfsKey::MlKem(ek_bytes) => {
                    let ek = EncapsulationKey768::new(
                        &ml_kem::array::Array::try_from(ek_bytes.as_slice())
                            .expect("key length checked"),
                    )
                    .map_err(|_| msg("vless encryption: invalid encapsulation key"))?;
                    let m = ml_kem::B32::from(rand_bytes::<32>());
                    let (ct, ss) = ek.encapsulate_deterministic(&m);
                    client_hello[offset..offset + MLKEM768_CT].copy_from_slice(&ct);
                    nfs_key = ss.to_vec();
                    index = MLKEM768_CT;
                }
            }
            if self.xor_mode > 0 {
                Ctr::new(&self.keys_bytes[j], &iv).xor(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.xor(&mut client_hello[offset..offset + 32]);
            }
            if j == self.keys.len() - 1 {
                break;
            }
            let mut ctr = Ctr::new(&nfs_key, &iv);
            let mut hash = self.hash32s[j + 1];
            ctr.xor(&mut hash);
            client_hello[offset + index..offset + index + 32].copy_from_slice(&hash);
            last_ctr = Some(ctr);
            offset += index + 32;
        }
        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);

        // 0-RTT with a valid session: preWrite only.
        if self.seconds > 0 {
            let session = self.session.lock().unwrap();
            if let Some(session) = session.as_ref().filter(|s| Instant::now() < s.expire) {
                let mut united_key = session.pfs_key.clone();
                united_key.extend_from_slice(&nfs_key);
                let sealed_len = nfs_aead.seal(&encode_length(32), &[]);
                client_hello[iv_and_relays..iv_and_relays + sealed_len.len()]
                    .copy_from_slice(&sealed_len);
                let sealed_ticket = nfs_aead.seal(&session.ticket, &[]);
                client_hello[iv_and_relays + 18..iv_and_relays + 18 + sealed_ticket.len()]
                    .copy_from_slice(&sealed_ticket);
                let pre_write = client_hello[..iv_and_relays + 18 + 32].to_vec();
                let aead = AeadCipher::new(
                    &client_hello[iv_and_relays + 18..iv_and_relays + 18 + 32],
                    &united_key,
                    use_aes,
                );
                let out_ctr = (self.xor_mode == 2).then(|| Ctr::new(&united_key, &iv));
                return Ok(bridge(
                    stream,
                    BridgeState {
                        united_key,
                        use_aes,
                        aead,
                        peer_aead: None,
                        peer_padding: None,
                        pre_write: Some(pre_write),
                        out_ctr,
                        peer_ctr: None,
                        xor_random: self.xor_mode == 2,
                        client: Some(self.clone()),
                    },
                ));
            }
        }

        // 1-RTT PFS exchange.
        let sealed = nfs_aead.seal(&encode_length(pfs_exchange_len - 18), &[]);
        client_hello[iv_and_relays..iv_and_relays + sealed.len()].copy_from_slice(&sealed);
        let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(rand_bytes::<64>()));
        let ek = dk.encapsulation_key().clone();
        let x_secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let mut pfs_public = ek.to_bytes().to_vec();
        pfs_public.extend_from_slice(x_public.as_bytes());
        let sealed = nfs_aead.seal(&pfs_public, &[]);
        client_hello[iv_and_relays + 18..iv_and_relays + 18 + sealed.len()]
            .copy_from_slice(&sealed);
        let padding_start = iv_and_relays + pfs_exchange_len;
        let sealed = nfs_aead.seal(&encode_length(padding_length - 18), &[]);
        client_hello[padding_start..padding_start + sealed.len()].copy_from_slice(&sealed);
        let padding_plain =
            client_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = nfs_aead.seal(&padding_plain, &[]);
        client_hello[padding_start + 18..padding_start + 18 + sealed.len()]
            .copy_from_slice(&sealed);

        padding_lens[0] += (iv_and_relays + pfs_exchange_len) as i64;
        let mut sent = 0usize;
        for (index, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent + *l as usize;
                stream
                    .write_all(&client_hello[sent..end])
                    .await
                    .map_err(|e| msg(format!("vless encryption write: {e}")))?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(index) {
                if *gap > 0 {
                    tokio::time::sleep(Duration::from_millis(*gap as u64)).await;
                }
            }
        }
        if sent < client_hello.len() {
            stream
                .write_all(&client_hello[sent..])
                .await
                .map_err(|e| msg(format!("vless encryption write: {e}")))?;
        }

        let mut encrypted_pfs = vec![0u8; MLKEM768_CT + 32 + 16];
        stream
            .read_exact(&mut encrypted_pfs)
            .await
            .map_err(|e| msg(format!("vless encryption read server hello: {e}")))?;
        let server_pfs = nfs_aead
            .open_nonce(Some([0xff; 12]), &encrypted_pfs, &[])
            .map_err(|_| msg("vless encryption: decrypt server hello"))?;
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(&server_pfs[..MLKEM768_CT])
            .expect("ciphertext length");
        let mlkem_key = dk.decapsulate(&ct);
        let mut peer_public = [0u8; 32];
        peer_public.copy_from_slice(&server_pfs[MLKEM768_CT..MLKEM768_CT + 32]);
        let x_key = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_public));
        let mut pfs_key = mlkem_key.to_vec();
        pfs_key.extend_from_slice(x_key.as_bytes());
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let aead = AeadCipher::new(&pfs_public, &united_key, use_aes);
        let mut peer_aead = AeadCipher::new(&server_pfs[..MLKEM768_CT + 32], &united_key, use_aes);
        let mut encrypted_ticket = vec![0u8; 32];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .map_err(|e| msg(format!("vless encryption read ticket: {e}")))?;
        let ticket_plain = peer_aead.open(&encrypted_ticket, &[])?;
        let seconds = decode_length(&ticket_plain) as u64;
        if self.seconds > 0 && seconds > 0 {
            *self.session.lock().unwrap() = Some(Session {
                expire: Instant::now() + Duration::from_secs(seconds),
                pfs_key: pfs_key.clone(),
                ticket: ticket_plain[..16].to_vec(),
            });
        }
        let mut encrypted_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_length)
            .await
            .map_err(|e| msg(format!("vless encryption read padding length: {e}")))?;
        let length_plain = peer_aead.open(&encrypted_length, &[])?;
        let peer_padding_len = decode_length(&length_plain);
        let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
            (
                Some(Ctr::new(&united_key, &iv)),
                Some(Ctr::new(&united_key, &ticket_plain[..16])),
            )
        } else {
            (None, None)
        };
        Ok(bridge(
            stream,
            BridgeState {
                united_key,
                use_aes,
                aead,
                peer_aead: Some(peer_aead),
                peer_padding: Some(peer_padding_len),
                pre_write: None,
                out_ctr,
                peer_ctr,
                xor_random: self.xor_mode == 2,
                client: None,
            },
        ))
    }

    pub(super) fn expire_session(&self, united_key: &[u8]) {
        let mut session = self.session.lock().unwrap();
        if let Some(s) = session.as_mut() {
            if united_key.starts_with(&s.pfs_key) {
                s.expire = Instant::now();
            }
        }
    }
}

pub(super) fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}
pub(super) fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | b[1] as usize
}
