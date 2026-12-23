//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub(super) const DEFAULT_PORT: u16 = 443;
pub(super) const DEFAULT_MTU: usize = 1400;
pub(super) const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

// SSTP control message types (MS-SSTP §2.2.1).
pub(super) const MSG_CALL_CONNECT_REQUEST: u16 = 1;
pub(super) const MSG_CALL_CONNECT_ACK: u16 = 2;
pub(super) const MSG_CALL_CONNECT_NAK: u16 = 3;
pub(super) const MSG_CALL_CONNECTED: u16 = 4;
pub(super) const MSG_CALL_ABORT: u16 = 5;
pub(super) const MSG_CALL_DISCONNECT: u16 = 6;
pub(super) const MSG_CALL_DISCONNECT_ACK: u16 = 7;
pub(super) const MSG_ECHO_REQUEST: u16 = 8;
pub(super) const MSG_ECHO_RESPONSE: u16 = 9;
// SSTP attribute IDs (MS-SSTP §2.2.2).
pub(super) const ATTR_NO_ERROR: u8 = 1;
pub(super) const ATTR_ENCAPSULATED_PROTOCOL: u8 = 2;
pub(super) const ATTR_STATUS_INFO: u8 = 3;
pub(super) const ATTR_CRYPTO_BINDING: u8 = 4;
pub(super) const ATTR_CRYPTO_BINDING_REQUEST: u8 = 5;
pub(super) const HASH_SHA1: u8 = 1;
pub(super) const HASH_SHA256: u8 = 2;

// PPP protocols.
pub(super) const PPP_IP: u16 = 0x0021;
pub(super) const PPP_IPV6: u16 = 0x0057;
pub(super) const PPP_MPPE: u16 = 0x00fd;
pub(super) const PPP_IPCP: u16 = 0x8021;
pub(super) const PPP_IPV6CP: u16 = 0x8057;
pub(super) const PPP_CCP: u16 = 0x80fd;
pub(super) const PPP_LCP: u16 = 0xc021;
pub(super) const PPP_PAP: u16 = 0xc023;
pub(super) const PPP_CHAP: u16 = 0xc223;
pub(super) const PPP_EAP: u16 = 0xc227;

// LCP/IPCP/CCP codes.
pub(super) const CODE_CONF_REQ: u8 = 1;
pub(super) const CODE_CONF_ACK: u8 = 2;
pub(super) const CODE_CONF_NAK: u8 = 3;
pub(super) const CODE_CONF_REJ: u8 = 4;
pub(super) const CODE_TERM_REQ: u8 = 5;
pub(super) const CODE_TERM_ACK: u8 = 6;
pub(super) const CODE_PROTO_REJ: u8 = 8;
pub(super) const CODE_ECHO_REQ: u8 = 9;
pub(super) const CODE_ECHO_REPLY: u8 = 10;

// ---- SSTP packet framing (MS-SSTP §2.2) ----

pub(super) fn sstp_packet(control: bool, body: &[u8]) -> Vec<u8> {
    let length = 4 + body.len();
    let mut packet = Vec::with_capacity(length);
    packet.push(0x10); // version 1.0
    packet.push(if control { 0x01 } else { 0x00 });
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

pub(super) fn sstp_attribute(id: u8, value: &[u8]) -> Vec<u8> {
    let mut attr = Vec::with_capacity(4 + value.len());
    attr.push(0); // reserved
    attr.push(id);
    attr.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    attr.extend_from_slice(value);
    attr
}

pub(super) fn sstp_control(message_type: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&message_type.to_be_bytes());
    body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
    for attr in attributes {
        body.extend_from_slice(attr);
    }
    sstp_packet(true, &body)
}

pub(super) struct ControlMessage {
    pub(super) message_type: u16,
    pub(super) attributes: Vec<(u8, Vec<u8>)>,
}

pub(super) fn parse_control(body: &[u8]) -> Result<ControlMessage, CoreError> {
    if body.len() < 4 {
        return Err(msg("sstp: truncated control message"));
    }
    let message_type = u16::from_be_bytes([body[0], body[1]]);
    let count = u16::from_be_bytes([body[2], body[3]]) as usize;
    let mut attributes = Vec::new();
    let mut offset = 4;
    for _ in 0..count {
        if offset + 4 > body.len() {
            return Err(msg("sstp: truncated attribute"));
        }
        let id = body[offset + 1];
        let length = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        if length < 4 || offset + length > body.len() {
            return Err(msg("sstp: invalid attribute length"));
        }
        attributes.push((id, body[offset + 4..offset + length].to_vec()));
        offset += length;
    }
    Ok(ControlMessage {
        message_type,
        attributes,
    })
}

impl ControlMessage {
    pub(super) fn attribute(&self, id: u8) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(attr_id, _)| *attr_id == id)
            .map(|(_, value)| value.as_slice())
    }
}

/// Buffered SSTP packet reader over the TLS stream; the
/// buffer also carries any bytes read past the HTTP headers.
pub(super) struct SstpConn {
    pub(super) stream: BoxStream,
    pub(super) buffer: Vec<u8>,
}

impl SstpConn {
    pub(super) async fn read_packet(&mut self) -> Result<(bool, Vec<u8>), CoreError> {
        loop {
            if self.buffer.len() >= 4 {
                if self.buffer[0] != 0x10 {
                    return Err(msg(format!(
                        "sstp: invalid packet version {:#04x}",
                        self.buffer[0]
                    )));
                }
                let control = self.buffer[1] & 0x01 != 0;
                let length = u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize & 0x0fff;
                if length < 4 {
                    return Err(msg("sstp: invalid packet length"));
                }
                if self.buffer.len() >= length {
                    let body = self.buffer[4..length].to_vec();
                    self.buffer.drain(..length);
                    return Ok((control, body));
                }
            }
            let mut chunk = [0u8; 16384];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| msg(format!("sstp: read: {e}")))?;
            if read == 0 {
                return Err(msg("sstp: connection closed"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    pub(super) async fn write_packet(&mut self, packet: &[u8]) -> Result<(), CoreError> {
        self.stream
            .write_all(packet)
            .await
            .map_err(|e| msg(format!("sstp: write: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| msg(format!("sstp: flush: {e}")))
    }

    pub(super) async fn read_http_headers(&mut self) -> Result<String, CoreError> {
        loop {
            if let Some(index) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let headers: Vec<u8> = self.buffer.drain(..index + 4).collect();
                return Ok(String::from_utf8_lossy(&headers).into_owned());
            }
            if self.buffer.len() > 65536 {
                return Err(msg("sstp: HTTP headers too large"));
            }
            let mut chunk = [0u8; 4096];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| msg(format!("sstp: read: {e}")))?;
            if read == 0 {
                return Err(msg("sstp: connection closed during HTTPS handshake"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}
