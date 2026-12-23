//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- PPP framing (RFC 1661, ACFC/PFC negotiated) ----

pub(super) fn ppp_frame(protocol: u16, payload: &[u8], acfc: bool, pfc: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 4);
    if !acfc {
        frame.extend_from_slice(&[0xff, 0x03]);
    }
    if pfc && protocol < 0x100 && protocol % 2 == 1 {
        frame.push(protocol as u8);
    } else {
        frame.extend_from_slice(&protocol.to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

pub(super) fn parse_ppp_frame(frame: &[u8]) -> Option<(u16, &[u8])> {
    let mut offset = 0;
    if frame.len() >= 2 && frame[0] == 0xff && frame[1] == 0x03 {
        offset = 2;
    }
    if offset >= frame.len() {
        return None;
    }
    if frame[offset] % 2 == 1 {
        Some((frame[offset] as u16, &frame[offset + 1..]))
    } else {
        if offset + 2 > frame.len() {
            return None;
        }
        Some((
            u16::from_be_bytes([frame[offset], frame[offset + 1]]),
            &frame[offset + 2..],
        ))
    }
}

pub(super) type PppOption = (u8, Vec<u8>);

pub(super) fn encode_options(options: &[PppOption]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in options {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    out
}

pub(super) fn decode_options(data: &[u8]) -> Vec<PppOption> {
    let mut options = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() {
        let kind = data[offset];
        let length = data[offset + 1] as usize;
        if length < 2 || offset + length > data.len() {
            break;
        }
        options.push((kind, data[offset + 2..offset + length].to_vec()));
        offset += length;
    }
    options
}

pub(super) fn control_packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + data.len());
    packet.push(code);
    packet.push(id);
    packet.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

pub(super) fn parse_control_packet(data: &[u8]) -> Option<(u8, u8, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if length < 4 || length > data.len() {
        return None;
    }
    Some((data[0], data[1], &data[4..length]))
}
