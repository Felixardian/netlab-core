//! Split from `ikev2.rs` (layout batch 4, pure move).

use super::*;

// ---- EAP (RFC 3748) ----

#[derive(Debug, Clone)]
pub(super) struct EapPacket {
    pub(super) code: u8, // 1 request, 2 response, 3 success, 4 failure
    pub(super) id: u8,
    pub(super) eap_type: Option<u8>,
    pub(super) data: Vec<u8>,
}

pub(super) fn eap_payload(packet: &EapPacket) -> IkePayload {
    let mut body = vec![packet.code, packet.id, 0, 0];
    if let Some(eap_type) = packet.eap_type {
        body.push(eap_type);
        body.extend_from_slice(&packet.data);
    }
    let length = body.len() as u16;
    body[2..4].copy_from_slice(&length.to_be_bytes());
    IkePayload {
        payload_type: PL_EAP,
        body,
    }
}

pub(super) fn parse_eap(body: &[u8]) -> Option<EapPacket> {
    if body.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([body[2], body[3]]) as usize;
    if length < 4 || length > body.len() {
        return None;
    }
    let (eap_type, data) = if length > 4 {
        (Some(body[4]), body[5..length].to_vec())
    } else {
        (None, Vec::new())
    };
    Some(EapPacket {
        code: body[0],
        id: body[1],
        eap_type,
        data,
    })
}

pub(super) const EAP_TYPE_IDENTITY: u8 = 1;
pub(super) const EAP_TYPE_TLS: u8 = 13;
pub(super) const EAP_TYPE_MSCHAPV2: u8 = 26;

// ---- EAP-TLS (RFC 5216, TLS 1.2) ----

/// One EAP-TLS peer over in-memory rustls. TLS 1.2 is forced:
/// the RFC 5216 MSK derivation is the RFC 5705 exporter with
/// label "client EAP encryption" and no context under TLS 1.2
/// (TLS 1.3 EAP-TLS, RFC 9190, uses a different exporter and
/// is not negotiated here).
pub(super) struct EapTlsPeer {
    pub(super) conn: rustls::Connection,
    /// TLS bytes not yet sent, fragmented at EAP layer.
    pub(super) outbound: Vec<u8>,
    pub(super) outbound_total: Option<usize>,
    /// Reassembly of inbound fragments.
    pub(super) inbound: Vec<u8>,
    pub(super) inbound_total: Option<usize>,
    pub(super) started: bool,
}

impl EapTlsPeer {
    pub(super) fn client(
        roots_der: &[Vec<u8>],
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
        server_name: &str,
    ) -> Result<Self, CoreError> {
        let mut roots = rustls::RootCertStore::empty();
        for der in roots_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                .map_err(|e| msg(format!("ikev2 eap_tls: trust root: {e}")))?;
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| msg(format!("ikev2 eap_tls: config: {e}")))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                chain_der
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
                rustls::pki_types::PrivateKeyDer::try_from(key_der)
                    .map_err(|e| msg(format!("ikev2 eap_tls: client key: {e}")))?,
            )
            .map_err(|e| msg(format!("ikev2 eap_tls: client certificate: {e}")))?;
        let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|_| msg(format!("ikev2 eap_tls: invalid server_name {server_name}")))?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(|e| msg(format!("ikev2 eap_tls: {e}")))?;
        Ok(Self {
            conn: rustls::Connection::Client(conn),
            outbound: Vec::new(),
            outbound_total: None,
            inbound: Vec::new(),
            inbound_total: None,
            started: false,
        })
    }

    pub(super) fn server(
        client_roots_der: &[Vec<u8>],
        chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
    ) -> Result<Self, CoreError> {
        let mut roots = rustls::RootCertStore::empty();
        for der in client_roots_der {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.clone()))
                .map_err(|e| msg(format!("ikev2 eap_tls: client trust root: {e}")))?;
        }
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|e| msg(format!("ikev2 eap_tls: client verifier: {e}")))?;
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| msg(format!("ikev2 eap_tls: config: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                chain_der
                    .into_iter()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
                rustls::pki_types::PrivateKeyDer::try_from(key_der)
                    .map_err(|e| msg(format!("ikev2 eap_tls: server key: {e}")))?,
            )
            .map_err(|e| msg(format!("ikev2 eap_tls: server certificate: {e}")))?;
        let conn = rustls::ServerConnection::new(std::sync::Arc::new(config))
            .map_err(|e| msg(format!("ikev2 eap_tls: {e}")))?;
        Ok(Self {
            conn: rustls::Connection::Server(conn),
            outbound: Vec::new(),
            outbound_total: None,
            inbound: Vec::new(),
            inbound_total: None,
            started: false,
        })
    }

    pub(super) fn collect_outbound(&mut self) {
        while self.conn.wants_write() {
            let mut buffer = Vec::new();
            match self.conn.write_tls(&mut buffer) {
                Ok(_) => self.outbound.extend_from_slice(&buffer),
                Err(_) => break,
            }
        }
        if self.outbound_total.is_none() && !self.outbound.is_empty() {
            self.outbound_total = Some(self.outbound.len());
        }
    }

    /// Next EAP-TLS data field to send (fragment or bare ACK).
    pub(super) fn next_outbound(&mut self) -> Vec<u8> {
        self.collect_outbound();
        if self.outbound.is_empty() {
            self.outbound_total = None;
            return vec![0]; // ACK, no flags
        }
        const FRAGMENT: usize = 1024;
        let total = self.outbound_total.unwrap_or(self.outbound.len());
        let take = FRAGMENT.min(self.outbound.len());
        let more = take < self.outbound.len();
        let first = total == self.outbound.len();
        let mut flags = 0u8;
        if more {
            flags |= 0x40; // M
        }
        let mut data = vec![flags];
        if first && more {
            data[0] |= 0x80; // L
            data.extend_from_slice(&(total as u32).to_be_bytes());
        }
        data.extend_from_slice(&self.outbound[..take]);
        self.outbound.drain(..take);
        if self.outbound.is_empty() {
            self.outbound_total = None;
        }
        data
    }

    /// Feed one inbound EAP-TLS data field. Returns true when a
    /// complete TLS flight was processed (caller should reply
    /// with `next_outbound`), false for a fragment ACK.
    pub(super) fn feed(&mut self, data: &[u8]) -> Result<bool, CoreError> {
        if data.is_empty() {
            return Err(msg("ikev2 eap_tls: empty EAP-TLS data"));
        }
        let flags = data[0];
        let mut offset = 1;
        if flags & 0x80 != 0 {
            if data.len() < 5 {
                return Err(msg("ikev2 eap_tls: truncated length field"));
            }
            self.inbound_total = Some(u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize);
            offset = 5;
        }
        if flags & 0x20 != 0 {
            // S: start (server -> client), no TLS data.
            self.started = true;
            return Ok(true);
        }
        let fragment = &data[offset..];
        if fragment.is_empty() {
            // ACK of our fragment; continue sending.
            return Ok(true);
        }
        self.inbound.extend_from_slice(fragment);
        if flags & 0x40 != 0 {
            return Ok(false); // more fragments coming: ACK
        }
        let flight = std::mem::take(&mut self.inbound);
        self.inbound_total = None;
        let mut cursor = std::io::Cursor::new(flight);
        while (cursor.position() as usize) < cursor.get_ref().len() {
            self.conn
                .read_tls(&mut cursor)
                .map_err(|e| msg(format!("ikev2 eap_tls: read: {e}")))?;
            self.conn
                .process_new_packets()
                .map_err(|e| msg(format!("ikev2 eap_tls: handshake: {e}")))?;
        }
        Ok(true)
    }

    pub(super) fn handshake_complete(&self) -> bool {
        !self.conn.is_handshaking()
    }

    pub(super) fn msk(&self) -> Result<[u8; 64], CoreError> {
        let mut material = [0u8; 128];
        self.conn
            .export_keying_material(&mut material, b"client EAP encryption", None)
            .map_err(|_| msg("ikev2 eap_tls: keying material export failed"))?;
        Ok(material[..64].try_into().unwrap())
    }
}

pub(super) fn cp_payload(cfg_type: u8, attrs: &[(u16, Vec<u8>)]) -> IkePayload {
    let mut body = vec![cfg_type, 0, 0, 0];
    for (attr_type, value) in attrs {
        body.extend_from_slice(&attr_type.to_be_bytes());
        body.extend_from_slice(&(value.len() as u16).to_be_bytes());
        body.extend_from_slice(value);
    }
    IkePayload {
        payload_type: PL_CP,
        body,
    }
}

pub(super) fn parse_cp(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut attrs = Vec::new();
    if body.len() < 4 {
        return attrs;
    }
    let mut offset = 4;
    while offset + 4 <= body.len() {
        let attr_type = u16::from_be_bytes(body[offset..offset + 2].try_into().unwrap()) & 0x7fff;
        let length = u16::from_be_bytes(body[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if offset + 4 + length > body.len() {
            break;
        }
        attrs.push((attr_type, body[offset + 4..offset + 4 + length].to_vec()));
        offset += 4 + length;
    }
    attrs
}

pub(super) fn ts_payload(payload_type: u8, ranges: &[(IpAddr, IpAddr)]) -> IkePayload {
    let mut body = vec![ranges.len() as u8, 0, 0, 0];
    for (start, end) in ranges {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                body.push(7);
                body.push(0);
                body.extend_from_slice(&16u16.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&65535u16.to_be_bytes());
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                body.push(8);
                body.push(0);
                body.extend_from_slice(&40u16.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&65535u16.to_be_bytes());
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            _ => {}
        }
    }
    IkePayload { payload_type, body }
}

pub(super) fn parse_ts(body: &[u8]) -> Vec<(IpAddr, IpAddr)> {
    let mut ranges = Vec::new();
    if body.len() < 4 {
        return ranges;
    }
    let count = body[0] as usize;
    let mut offset = 4;
    for _ in 0..count {
        if offset + 8 > body.len() {
            break;
        }
        let ts_type = body[offset];
        let length = u16::from_be_bytes(body[offset + 2..offset + 4].try_into().unwrap()) as usize;
        if length < 8 || offset + length > body.len() {
            break;
        }
        let selector = &body[offset..offset + length];
        match ts_type {
            7 if length >= 16 => {
                ranges.push((
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        selector[8],
                        selector[9],
                        selector[10],
                        selector[11],
                    )),
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        selector[12],
                        selector[13],
                        selector[14],
                        selector[15],
                    )),
                ));
            }
            8 if length >= 40 => {
                let mut start = [0u8; 16];
                let mut end = [0u8; 16];
                start.copy_from_slice(&selector[8..24]);
                end.copy_from_slice(&selector[24..40]);
                ranges.push((
                    IpAddr::V6(std::net::Ipv6Addr::from(start)),
                    IpAddr::V6(std::net::Ipv6Addr::from(end)),
                ));
            }
            _ => {}
        }
        offset += length;
    }
    ranges
}

pub(super) fn notify_payload(notify_type: u16, data: &[u8]) -> IkePayload {
    let mut body = vec![0, 0];
    body.extend_from_slice(&notify_type.to_be_bytes());
    body.extend_from_slice(data);
    IkePayload {
        payload_type: PL_NOTIFY,
        body,
    }
}

pub(super) fn nat_d_payload(
    notify_type: u16,
    spi_i: u64,
    spi_r: u64,
    addr: SocketAddr,
) -> IkePayload {
    let mut hasher = Sha1::new();
    hasher.update(spi_i.to_be_bytes());
    hasher.update(spi_r.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => hasher.update(v4.octets()),
        IpAddr::V6(v6) => hasher.update(v6.octets()),
    }
    hasher.update(addr.port().to_be_bytes());
    notify_payload(notify_type, &hasher.finalize())
}

/// NAT_DETECTION_SOURCE_IP payload we send. ESP in this
/// subset is always UDP-encapsulated (no raw IP proto 50),
/// so the peer must keep NAT-T encapsulation installed for
/// the Child SA. A kernel peer (strongSwan/XFRM) decides
/// encapsulation from NAT detection (RFC 7296 §2.23,
/// RFC 3948): if our source hash matches the address it
/// observes, it concludes "not behind NAT" and reinstalls
/// the SA without UDP encapsulation, after which our
/// UDP-encapsulated ESP is dropped. Hashing the unspecified
/// address (same family/port) fakes a NAT situation and
/// forces encapsulation, the same technique as strongSwan
/// `force_encaps`. This must be used for every NAT-D source
/// hash we send (SA_INIT, MOBIKE UPDATE_SA_ADDRESSES,
/// COOKIE2 probe, DPD, informational response): sending a
/// real hash in any later exchange flips encapsulation off
/// mid-session. Expected-hash computations for detecting
/// the peer's NAT / observed address stay real
/// (`nat_d_payload`).
pub(super) fn nat_d_src_payload(spi_i: u64, spi_r: u64, local: SocketAddr) -> IkePayload {
    let unspecified = match local.ip() {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    nat_d_payload(
        NOTIFY_NAT_D_SRC,
        spi_i,
        spi_r,
        SocketAddr::new(unspecified, local.port()),
    )
}
