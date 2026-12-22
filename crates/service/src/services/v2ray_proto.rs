// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- experimental.v2ray_api StatsService (gRPC h2c) ----
//
// experimental/v2rayapi: v2ray.core.app.stats.command
// StatsService GetStats/QueryStats/GetSysStats. Counter names
// follow v2ray: inbound>>>tag>>>traffic>>>uplink|downlink,
// outbound>>>tag>>>traffic>>>..., user>>>name>>>traffic>>>...

pub(crate) fn proto_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

#[doc(hidden)]
pub fn proto_string(out: &mut Vec<u8>, field: u64, value: &str) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

pub(crate) fn proto_int64(out: &mut Vec<u8>, field: u64, value: i64) {
    proto_varint(out, field << 3);
    proto_varint(out, value as u64);
}

pub(crate) fn proto_message(out: &mut Vec<u8>, field: u64, body: &[u8]) {
    proto_varint(out, (field << 3) | 2);
    proto_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Parse a protobuf message into (field, wire, value bytes /
/// varint) tuples; enough for the stats requests.
#[doc(hidden)]
pub fn proto_fields(body: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
    fn read_varint(body: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *body.get(*pos)?;
            *pos += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(tag) = read_varint(body, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        match tag & 7 {
            0 => {
                let Some(value) = read_varint(body, &mut pos) else {
                    break;
                };
                out.push((field, 0, value.to_be_bytes().to_vec()));
            }
            2 => {
                let Some(len) = read_varint(body, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > body.len() {
                    break;
                }
                out.push((field, 2, body[pos..pos + len].to_vec()));
                pos += len;
            }
            5 => {
                if pos + 4 > body.len() {
                    break;
                }
                out.push((field, 5, body[pos..pos + 4].to_vec()));
                pos += 4;
            }
            1 => {
                if pos + 8 > body.len() {
                    break;
                }
                out.push((field, 1, body[pos..pos + 8].to_vec()));
                pos += 8;
            }
            _ => break,
        }
    }
    out
}

/// gRPC grpc-message percent-encoding.
pub(crate) fn grpc_message_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn stat_message(name: &str, value: i64) -> Vec<u8> {
    let mut stat = Vec::new();
    proto_string(&mut stat, 1, name);
    proto_int64(&mut stat, 2, value);
    stat
}
