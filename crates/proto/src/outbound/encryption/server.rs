//! Split from `encryption.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- server (`decryption`) ----
//
// Semantics checked against Xray-core `proxy/vless/encryption`
// (server.go/config parsing in infra/conf/vless.go) and the
// Project X VLESS docs, reimplemented here (not copied):
// - third block is ticket seconds: `600s`, `600`, or a range
//   `300-600s` (only the trailing `s` is stripped, so
//   `300s-600s` is invalid); `0s` disables 0-RTT. A single value
//   issues tickets valid for a random 50-100% of it, a range for
//   a random value inside it; the issued seconds overwrite the
//   first two ticket bytes. The server keeps the session for
//   max(from, to) plus a cleanup grace (Xray's per-minute bucket
//   sweep), i.e. longer than the seconds told to the client.
// - replay: a 0-RTT presentation whose NFS key was already used
//   with that ticket is rejected (`replay detected`); the used
//   NFS keys are remembered per ticket for its whole lifetime.
// - relays run in config key order; each relay after the first
//   has its first 32 bytes masked by a CTR stream keyed with the
//   previous relay's NFS key (the stream first unmasks the
//   blake3 hash32 of the next public key, which is verified),
//   and xorpub/random additionally mask each relay with a CTR
//   keyed by that relay's public key bytes.
// - failure: handshake errors just close the connection, except
//   an unknown/expired ticket, which is answered with 1279-2279
//   random noise bytes (not a valid record header) so the client
//   drops the ticket and re-handshakes. There is no fallback
//   (Xray forbids fallbacks together with decryption).
// - padding timing: the server hello is written in padding
//   fragments with the configured gaps between them, and only
//   then is the client's padding read, so a slowly-padded
//   client hello does not stall the exchange.

pub(super) enum NfsSKey {
    X25519([u8; 32]),
    MlKemSeed([u8; 64]),
}

pub(super) struct ServerSession {
    pub(super) expire: Instant,
    pub(super) pfs_key: Vec<u8>,
    pub(super) nfs_keys: std::collections::HashSet<[u8; 32]>,
}

/// VLESS Encryption server instance. One instance per inbound:
/// the ticket/session table must survive across connections for
/// 0-RTT resumption and replay detection.
pub struct VlessDecryption {
    pub(super) keys: Vec<NfsSKey>,
    pub(super) public_bytes: Vec<Vec<u8>>,
    pub(super) hash32s: Vec<[u8; 32]>,
    pub(super) relays_length: usize,
    pub(super) xor_mode: u32,
    pub(super) seconds_from: i64,
    pub(super) seconds_to: i64,
    pub(super) padding_lens: Vec<[i64; 3]>,
    pub(super) padding_gaps: Vec<[i64; 3]>,
    pub(super) sessions: Mutex<std::collections::HashMap<[u8; 16], ServerSession>>,
}

impl VlessDecryption {
    /// Server counterpart of the client's `parse`. Returns
    /// Ok(None) for ""/"none".
    pub fn parse(decryption: &str) -> Result<Option<Self>, CoreError> {
        if decryption.is_empty() || decryption == "none" {
            return Ok(None);
        }
        let invalid = |m: &str| msg(format!("invalid VLESS decryption: {m}"));
        let parts: Vec<&str> = decryption.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(invalid("method"));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            _ => return Err(invalid("unknown mode")),
        };
        // Ticket seconds: `600s` / `600` / `300-600s` / `0s`.
        let seconds_part = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let (from_s, to_s) = match seconds_part.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (seconds_part, None),
        };
        let parse_seconds = |s: &str| -> Result<i64, CoreError> {
            let v: i64 = s.parse().map_err(|_| invalid("invalid ticket seconds"))?;
            // The issued seconds travel in a u16 ticket prefix;
            // Xray silently truncates, we reject instead.
            if !(0..=65535).contains(&v) {
                return Err(invalid("ticket seconds out of range"));
            }
            Ok(v)
        };
        let seconds_from = parse_seconds(from_s)?;
        let seconds_to = match to_s {
            Some(s) => parse_seconds(s)?,
            None => 0,
        };
        if to_s.is_some() && seconds_to < seconds_from {
            return Err(invalid("ticket seconds range is reversed"));
        }
        let mut paddings: Vec<&str> = Vec::new();
        let mut keys_bytes: Vec<Vec<u8>> = Vec::new();
        for field in &parts[3..] {
            if field.is_empty() {
                return Err(invalid("empty block"));
            }
            if field.len() < 20 {
                if !keys_bytes.is_empty() {
                    return Err(invalid("padding parameter after keys"));
                }
                paddings.push(field);
                continue;
            }
            let key =
                common::vless_encryption::decode_key(field).ok_or_else(|| invalid("decode key"))?;
            if key.len() != 32 && key.len() != 64 {
                return Err(invalid(&format!("invalid key length: {}", key.len())));
            }
            keys_bytes.push(key);
        }
        if keys_bytes.is_empty() {
            return Err(invalid("missing key"));
        }
        let mut keys = Vec::new();
        let mut public_bytes = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        for key in &keys_bytes {
            if key.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(key);
                let secret = x25519_dalek::StaticSecret::from(arr);
                public_bytes.push(x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec());
                keys.push(NfsSKey::X25519(arr));
                relays_length += 64;
            } else {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(key);
                let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(seed));
                public_bytes.push(dk.encapsulation_key().to_bytes().to_vec());
                keys.push(NfsSKey::MlKemSeed(seed));
                relays_length += MLKEM768_CT + 32;
            }
            hash32s.push(*blake3::hash(public_bytes.last().unwrap()).as_bytes());
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) =
            common::vless_encryption::parse_padding(&paddings.join("."))
                .map_err(|_| invalid("invalid padding"))?;
        Ok(Some(Self {
            keys,
            public_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            sessions: Mutex::new(std::collections::HashMap::new()),
        }))
    }

    pub(super) fn prune_sessions(
        &self,
        sessions: &mut std::collections::HashMap<[u8; 16], ServerSession>,
    ) {
        let now = Instant::now();
        sessions.retain(|_, s| now < s.expire);
    }

    /// Server handshake: consumes the client hello (and, for
    /// 1-RTT, the client padding after sending the server hello)
    /// and returns the record-layer stream carrying plain VLESS.
    pub async fn handshake(&self, mut stream: BoxStream) -> Result<BoxStream, CoreError> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        stream
            .read_exact(&mut iv_and_relays)
            .await
            .map_err(|e| msg(format!("vless decryption read client hello: {e}")))?;
        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut relays = iv_and_relays[16..].to_vec();
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let mut offset = 0usize;
        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                // Recover this relay's first 32 bytes; the CTR
                // stream continues from unmasking the hash32.
                ctr.xor(&mut relays[offset..offset + 32]);
            }
            let index = match key {
                NfsSKey::X25519(_) => 32,
                NfsSKey::MlKemSeed(_) => MLKEM768_CT,
            };
            if self.xor_mode > 0 {
                Ctr::new(&self.public_bytes[j], &iv).xor(&mut relays[offset..offset + index]);
            }
            nfs_key = match key {
                NfsSKey::X25519(private) => {
                    let mut peer = [0u8; 32];
                    peer.copy_from_slice(&relays[offset..offset + 32]);
                    if peer[31] > 127 {
                        return Err(msg(
                            "vless decryption: highest bit of peer X25519 public key is not 0",
                        ));
                    }
                    let secret = x25519_dalek::StaticSecret::from(*private);
                    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                    if !shared.was_contributory() {
                        return Err(msg("vless decryption: low-order X25519 public key"));
                    }
                    shared.as_bytes().to_vec()
                }
                NfsSKey::MlKemSeed(seed) => {
                    let dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from(*seed));
                    let ct = ml_kem::ml_kem_768::Ciphertext::try_from(
                        &relays[offset..offset + MLKEM768_CT],
                    )
                    .expect("ciphertext length");
                    dk.decapsulate(&ct).to_vec()
                }
            };
            if j == self.keys.len() - 1 {
                break;
            }
            offset += index;
            let mut ctr = Ctr::new(&nfs_key, &iv);
            ctr.xor(&mut relays[offset..offset + 32]);
            if relays[offset..offset + 32] != self.hash32s[j + 1] {
                return Err(msg("vless decryption: unexpected hash32"));
            }
            last_ctr = Some(ctr);
            offset += 32;
        }

        // The record AEAD choice (AES-GCM vs ChaCha) is the
        // client's hardware call; if our guess fails to open the
        // length, flip it once like Xray does.
        let mut use_aes = has_aes_hw();
        let mut encrypted_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_length)
            .await
            .map_err(|e| msg(format!("vless decryption read length: {e}")))?;
        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
        let length_plain = match nfs_aead.open(&encrypted_length, &[]) {
            Ok(p) => p,
            Err(_) => {
                use_aes = !use_aes;
                nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
                nfs_aead
                    .open(&encrypted_length, &[])
                    .map_err(|_| msg("vless decryption: decrypt length failed"))?
            }
        };
        let length = decode_length(&length_plain);

        if length == 32 {
            // 0-RTT resumption.
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(msg("vless decryption: 0-RTT is not allowed"));
            }
            let mut encrypted_ticket = vec![0u8; 32];
            stream
                .read_exact(&mut encrypted_ticket)
                .await
                .map_err(|e| msg(format!("vless decryption read ticket: {e}")))?;
            let ticket_plain = nfs_aead
                .open(&encrypted_ticket, &[])
                .map_err(|_| msg("vless decryption: decrypt ticket failed"))?;
            let ticket: [u8; 16] = ticket_plain[..16].try_into().unwrap();
            let nfs_key_arr: [u8; 32] = nfs_key[..32].try_into().unwrap();
            let pfs_key = {
                let mut sessions = self.sessions.lock().unwrap();
                self.prune_sessions(&mut sessions);
                match sessions.get_mut(&ticket) {
                    None => None,
                    Some(session) => {
                        if !session.nfs_keys.insert(nfs_key_arr) {
                            return Err(msg("vless decryption: replay detected"));
                        }
                        Some(session.pfs_key.clone())
                    }
                }
            };
            let Some(pfs_key) = pfs_key else {
                // Unknown/expired ticket: answer with noise that
                // is not a valid record header so the client
                // drops the ticket and re-handshakes.
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noise = vec![0u8; noise_len];
                loop {
                    getrandom::fill(&mut noise).expect("getrandom");
                    let rec_len = ((noise[3] as usize) << 8) | noise[4] as usize;
                    if !(noise[0] == 23
                        && noise[1] == 3
                        && noise[2] == 3
                        && (17..=MAX_RECORD_LEN).contains(&rec_len))
                    {
                        break;
                    }
                }
                let _ = stream.write_all(&noise).await;
                return Err(msg("vless decryption: expired ticket"));
            };
            let mut united_key = pfs_key;
            united_key.extend_from_slice(&nfs_key);
            let server_random: [u8; 16] = rand_bytes();
            let aead = AeadCipher::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadCipher::new(&encrypted_ticket, &united_key, use_aes);
            let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
                (
                    Some(Ctr::new(&united_key, &server_random)),
                    Some(Ctr::new(&united_key, &iv)),
                )
            } else {
                (None, None)
            };
            return Ok(bridge(
                stream,
                BridgeState {
                    united_key,
                    use_aes,
                    aead,
                    peer_aead: Some(peer_aead),
                    peer_padding: None,
                    pre_write: Some(server_random.to_vec()),
                    out_ctr,
                    peer_ctr,
                    xor_random: self.xor_mode == 2,
                    client: None,
                },
            ));
        }

        // 1-RTT PFS exchange.
        if length < MLKEM768_EK + 32 + 16 {
            return Err(msg("vless decryption: too short length"));
        }
        let mut encrypted_pfs = vec![0u8; length];
        stream
            .read_exact(&mut encrypted_pfs)
            .await
            .map_err(|e| msg(format!("vless decryption read pfs public key: {e}")))?;
        let pfs_public = nfs_aead
            .open(&encrypted_pfs, &[])
            .map_err(|_| msg("vless decryption: decrypt pfs public key failed"))?;
        let client_ek = EncapsulationKey768::new(
            &ml_kem::array::Array::try_from(&pfs_public[..MLKEM768_EK])
                .expect("key length checked"),
        )
        .map_err(|_| msg("vless decryption: invalid ML-KEM-768 encapsulation key"))?;
        let m = ml_kem::B32::from(rand_bytes::<32>());
        let (ct, mlkem_key) = client_ek.encapsulate_deterministic(&m);
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&pfs_public[MLKEM768_EK..MLKEM768_EK + 32]);
        let x_secret = x25519_dalek::StaticSecret::from(rand_bytes::<32>());
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let x_shared = x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
        if !x_shared.was_contributory() {
            return Err(msg("vless decryption: low-order X25519 public key"));
        }
        let mut pfs_key = mlkem_key.to_vec();
        pfs_key.extend_from_slice(x_shared.as_bytes());
        let mut server_pfs_public = ct.to_vec();
        server_pfs_public.extend_from_slice(x_public.as_bytes());
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let mut aead = AeadCipher::new(&server_pfs_public, &united_key, use_aes);
        let peer_aead = AeadCipher::new(&pfs_public[..MLKEM768_EK + 32], &united_key, use_aes);

        let mut ticket: [u8; 16] = rand_bytes();
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_length(seconds as usize));
        if seconds > 0 {
            // Retain for max(from, to) plus cleanup grace, not
            // just the seconds issued to the client.
            let retain = self.seconds_from.max(self.seconds_to) as u64 + 120;
            let mut sessions = self.sessions.lock().unwrap();
            self.prune_sessions(&mut sessions);
            sessions.insert(
                ticket,
                ServerSession {
                    expire: Instant::now() + Duration::from_secs(retain),
                    pfs_key: pfs_key.clone(),
                    nfs_keys: std::collections::HashSet::new(),
                },
            );
        }

        let (padding_length, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let pfs_exchange_len = MLKEM768_CT + 32 + 16;
        let mut server_hello = vec![0u8; pfs_exchange_len + 32 + padding_length];
        let sealed = nfs_aead.seal_nonce(Some([0xff; 12]), &server_pfs_public, &[]);
        server_hello[..sealed.len()].copy_from_slice(&sealed);
        let sealed = aead.seal(&ticket, &[]);
        server_hello[pfs_exchange_len..pfs_exchange_len + sealed.len()].copy_from_slice(&sealed);
        let padding_start = pfs_exchange_len + 32;
        let sealed = aead.seal(&encode_length(padding_length - 18), &[]);
        server_hello[padding_start..padding_start + sealed.len()].copy_from_slice(&sealed);
        let padding_plain =
            server_hello[padding_start + 18..padding_start + padding_length - 16].to_vec();
        let sealed = aead.seal(&padding_plain, &[]);
        server_hello[padding_start + 18..padding_start + 18 + sealed.len()]
            .copy_from_slice(&sealed);

        // Fragmented write with gaps, then read the client
        // padding (the client may still be sending it slowly).
        padding_lens[0] += (pfs_exchange_len + 32) as i64;
        let mut sent = 0usize;
        for (index, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                let end = sent + *l as usize;
                stream
                    .write_all(&server_hello[sent..end])
                    .await
                    .map_err(|e| msg(format!("vless decryption write server hello: {e}")))?;
                sent = end;
            }
            if let Some(gap) = padding_gaps.get(index) {
                if *gap > 0 {
                    tokio::time::sleep(Duration::from_millis(*gap as u64)).await;
                }
            }
        }
        if sent < server_hello.len() {
            stream
                .write_all(&server_hello[sent..])
                .await
                .map_err(|e| msg(format!("vless decryption write server hello: {e}")))?;
        }

        let mut encrypted_pad_length = vec![0u8; 18];
        stream
            .read_exact(&mut encrypted_pad_length)
            .await
            .map_err(|e| msg(format!("vless decryption read padding length: {e}")))?;
        let pad_length_plain = nfs_aead
            .open(&encrypted_pad_length, &[])
            .map_err(|_| msg("vless decryption: decrypt padding length failed"))?;
        let pad_length = decode_length(&pad_length_plain);
        let mut encrypted_padding = vec![0u8; pad_length];
        stream
            .read_exact(&mut encrypted_padding)
            .await
            .map_err(|e| msg(format!("vless decryption read padding: {e}")))?;
        nfs_aead
            .open(&encrypted_padding, &[])
            .map_err(|_| msg("vless decryption: decrypt padding failed"))?;

        let (out_ctr, peer_ctr) = if self.xor_mode == 2 {
            (
                Some(Ctr::new(&united_key, &ticket)),
                Some(Ctr::new(&united_key, &iv)),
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
                peer_padding: None,
                pre_write: None,
                out_ctr,
                peer_ctr,
                xor_random: self.xor_mode == 2,
                client: None,
            },
        ))
    }
}
