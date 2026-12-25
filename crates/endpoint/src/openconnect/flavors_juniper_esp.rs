//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

// ---- Juniper ESP (NC / Pulse) ----
//
// ESP (RFC 4303) AES-CBC + HMAC-MD5-96 / SHA1-96 /
// SHA256-128 as negotiated by Juniper gateways; next header
// 4/41, or 5 for LZO-compressed IPv4 (decompression
// unimplemented: such SAs stay on the TLS data plane).

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum EspEnc {
    Aes128,
    Aes256,
}

impl EspEnc {
    pub(super) fn key_len(self) -> usize {
        match self {
            EspEnc::Aes128 => 16,
            EspEnc::Aes256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum EspHmac {
    Md5,
    Sha1,
    Sha256,
}

impl EspHmac {
    pub(super) fn key_len(self) -> usize {
        match self {
            EspHmac::Md5 => 16,
            EspHmac::Sha1 => 20,
            EspHmac::Sha256 => 32,
        }
    }
    pub(super) fn icv_len(self) -> usize {
        match self {
            EspHmac::Md5 | EspHmac::Sha1 => 12,
            EspHmac::Sha256 => 16,
        }
    }
}

pub(super) fn hmac_digest(kind: EspHmac, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn hmac<D: sha1::Digest>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let hashed = D::digest(key);
            key_block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = D::new();
        inner.update(&ipad);
        inner.update(data);
        let inner = inner.finalize();
        let mut outer = D::new();
        outer.update(&opad);
        outer.update(&inner);
        outer.finalize().to_vec()
    }
    match kind {
        EspHmac::Md5 => hmac::<md5::Md5>(key, data),
        EspHmac::Sha1 => hmac::<sha1::Sha1>(key, data),
        EspHmac::Sha256 => hmac::<sha2::Sha256>(key, data),
    }
}

pub(super) fn oc_aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut out = Vec::with_capacity(plain.len());
    let mut previous = *iv;
    for chunk in plain.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let mut block = aes::Block::from(block);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
        }
        previous = block.into();
        out.extend_from_slice(&previous);
    }
    out
}

pub(super) fn oc_aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
        return None;
    }
    let mut out = Vec::with_capacity(cipher.len());
    let mut previous = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let mut block = *aes::Block::from_slice(chunk);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
            _ => aes::Aes256::new_from_slice(key)
                .unwrap()
                .decrypt_block(&mut block),
        }
        for i in 0..16 {
            out.push(block[i] ^ previous[i]);
        }
        previous = *chunk;
    }
    Some(out)
}

pub(super) struct JuniperEsp {
    pub(super) spi_out: u32,
    pub(super) spi_in: u32,
    pub(super) enc: EspEnc,
    pub(super) hmac: EspHmac,
    pub(super) enc_key_out: Vec<u8>,
    pub(super) hmac_key_out: Vec<u8>,
    pub(super) enc_key_in: Vec<u8>,
    pub(super) hmac_key_in: Vec<u8>,
    pub(super) seq_out: u32,
    pub(super) replay_highest: u32,
    pub(super) replay_bitmap: u64,
}

impl JuniperEsp {
    pub(super) fn encrypt(&mut self, payload: &[u8], next_header: u8) -> Vec<u8> {
        self.seq_out = self.seq_out.wrapping_add(1);
        let seq = self.seq_out;
        let mut plain = payload.to_vec();
        let pad = (16 - ((plain.len() + 2) % 16)) % 16;
        for i in 0..pad {
            plain.push((i + 1) as u8);
        }
        plain.push(pad as u8);
        plain.push(next_header);
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).expect("getrandom");
        let ciphertext = oc_aes_cbc_encrypt(&self.enc_key_out, &iv, &plain);
        let mut out = Vec::new();
        out.extend_from_slice(&self.spi_out.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        let icv = hmac_digest(self.hmac, &self.hmac_key_out, &out);
        out.extend_from_slice(&icv[..self.hmac.icv_len()]);
        out
    }

    pub(super) fn decrypt(&mut self, data: &[u8]) -> Option<(Vec<u8>, u8)> {
        let icv_len = self.hmac.icv_len();
        if data.len() < 8 + 16 + 16 + icv_len {
            return None;
        }
        let spi = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if spi != self.spi_in {
            return None;
        }
        let seq = u32::from_be_bytes(data[4..8].try_into().unwrap());
        let (signed, icv) = data.split_at(data.len() - icv_len);
        let expected = hmac_digest(self.hmac, &self.hmac_key_in, signed);
        if expected[..icv_len] != *icv {
            return None;
        }
        let iv: [u8; 16] = data[8..24].try_into().unwrap();
        let plain = oc_aes_cbc_decrypt(&self.enc_key_in, &iv, &data[24..data.len() - icv_len])?;
        if plain.len() < 2 {
            return None;
        }
        let pad_length = plain[plain.len() - 2] as usize;
        if pad_length + 2 > plain.len() {
            return None;
        }
        for i in 0..pad_length {
            if plain[plain.len() - 2 - pad_length + i] != (i + 1) as u8 {
                return None;
            }
        }
        // Replay window (64 packets).
        if seq == 0 {
            return None;
        }
        if seq > self.replay_highest {
            let shift = seq - self.replay_highest;
            self.replay_bitmap = if shift >= 64 {
                1
            } else {
                (self.replay_bitmap << shift) | 1
            };
            self.replay_highest = seq;
        } else {
            let diff = self.replay_highest - seq;
            if diff >= 64 || self.replay_bitmap & (1u64 << diff) != 0 {
                return None;
            }
            self.replay_bitmap |= 1u64 << diff;
        }
        let next_header = plain[plain.len() - 1];
        Some((plain[..plain.len() - pad_length - 2].to_vec(), next_header))
    }
}

pub(super) fn random_bytes_oc(count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes).expect("getrandom");
    bytes
}

pub(super) fn random_u32_oc() -> u32 {
    u32::from_be_bytes(random_bytes_oc(4).try_into().unwrap())
}

/// Buffered stream reader for oNCP / IF-T pumps.
pub(super) struct OcStream {
    pub(super) stream: BoxStream,
    pub(super) buffer: Vec<u8>,
}

impl OcStream {
    pub(super) async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buffer.len() < count {
            let mut chunk = [0u8; 16384];
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| msg(format!("openconnect: read: {e}")))?;
            if n == 0 {
                return Err(msg("openconnect: connection closed"));
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(self.buffer.drain(..count).collect())
    }
    pub(super) async fn write_all(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| msg(format!("openconnect: write: {e}")))
    }
}

pub(super) async fn resolve_server_ip(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
) -> Result<IpAddr, CoreError> {
    if let Ok(ip) = url.host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            &url.host,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            tag,
            false,
        )
        .await?;
    ips.first()
        .copied()
        .ok_or_else(|| msg("openconnect: server did not resolve"))
}

/// Try to establish the Juniper ESP UDP channel: bind, send
/// a probe packet, wait for the server's probe response.
pub(super) async fn juniper_esp_probe(
    engine: &Arc<dyn DialContext>,
    url: &ServerUrl,
    tag: &str,
    options: &OpenConnectOptions,
    esp: &mut JuniperEsp,
    esp_port: u16,
) -> Option<tokio::net::UdpSocket> {
    if options.common.detour.is_some() {
        oc_warn(
            engine,
            tag,
            format!(
                "openconnect endpoint {tag}: ESP-over-UDP with detour unimplemented, using the TLS tunnel"
            ),
        );
        return None;
    }
    let server_ip = resolve_server_ip(engine, url, tag, options).await.ok()?;
    let bind: std::net::SocketAddr = if server_ip.is_ipv6() {
        format!("[::]:{}", options.dtls_local_port).parse().unwrap()
    } else {
        format!("0.0.0.0:{}", options.dtls_local_port)
            .parse()
            .unwrap()
    };
    let socket = tokio::net::UdpSocket::bind(bind).await.ok()?;
    // Data-plane ESP socket bypassing the net bind factory:
    // same best-effort 8 MiB UDP buffers as factory sockets.
    net::apply_udp_socket_buffer_to(&socket);
    socket
        .connect(std::net::SocketAddr::new(server_ip, esp_port))
        .await
        .ok()?;
    let probe = esp.encrypt(&[0], 4);
    socket.send(&probe).await.ok()?;
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            // The response may be a probe (1 zero byte) or
            // real data; either proves the channel.
            if esp.decrypt(&buf[..n]).is_some() {
                Some(socket)
            } else {
                None
            }
        }
        _ => None,
    }
}
