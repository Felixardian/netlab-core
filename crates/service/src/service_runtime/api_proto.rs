// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- api (`service/api`, `daemon/started_service.proto`) ----

/// Minimal protobuf wire helpers (hand-rolled; the daemon
/// StartedService message shapes are small and stable).
#[doc(hidden)]
pub mod proto_wire {
    pub fn varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }
    pub fn tag(out: &mut Vec<u8>, field: u32, wire: u32) {
        varint(out, ((field as u64) << 3) | wire as u64);
    }
    pub fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
        message(out, field, value);
    }

    pub fn string(out: &mut Vec<u8>, field: u32, value: &str) {
        if value.is_empty() {
            return;
        }
        tag(out, field, 2);
        varint(out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }

    pub fn uint32(out: &mut Vec<u8>, field: u32, value: u32) {
        uint64(out, field, u64::from(value));
    }

    pub fn uint64(out: &mut Vec<u8>, field: u32, value: u64) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value);
    }
    pub fn int32(out: &mut Vec<u8>, field: u32, value: i32) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value as i64 as u64);
    }
    pub fn int64(out: &mut Vec<u8>, field: u32, value: i64) {
        if value == 0 {
            return;
        }
        tag(out, field, 0);
        varint(out, value as u64);
    }
    pub fn boolean(out: &mut Vec<u8>, field: u32, value: bool) {
        if !value {
            return;
        }
        tag(out, field, 0);
        varint(out, 1);
    }
    /// Embedded message / bytes field; empty payloads are still
    /// emitted (proto3 message presence), unlike scalar zero.
    pub fn message(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        tag(out, field, 2);
        varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    pub struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }
    impl<'a> Reader<'a> {
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }
        pub fn varint(&mut self) -> Option<u64> {
            let mut value: u64 = 0;
            let mut shift = 0;
            loop {
                let byte = *self.buf.get(self.pos)?;
                self.pos += 1;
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
        /// Next (field, wire, raw value bytes or varint).
        pub fn next_field(&mut self) -> Option<(u32, u32, FieldValue<'a>)> {
            if self.pos >= self.buf.len() {
                return None;
            }
            let key = self.varint()?;
            let field = (key >> 3) as u32;
            let wire = (key & 7) as u32;
            let value = match wire {
                0 => FieldValue::Varint(self.varint()?),
                2 => {
                    let len = self.varint()? as usize;
                    let slice = self.buf.get(self.pos..self.pos + len)?;
                    self.pos += len;
                    FieldValue::Bytes(slice)
                }
                5 => {
                    let slice = self.buf.get(self.pos..self.pos + 4)?;
                    self.pos += 4;
                    FieldValue::Bytes(slice)
                }
                1 => {
                    let slice = self.buf.get(self.pos..self.pos + 8)?;
                    self.pos += 8;
                    FieldValue::Bytes(slice)
                }
                _ => return None,
            };
            Some((field, wire, value))
        }
        pub fn string_field(&mut self, wanted: u32) -> Option<String> {
            while let Some((field, _, value)) = self.next_field() {
                if field == wanted {
                    if let FieldValue::Bytes(bytes) = value {
                        return Some(String::from_utf8_lossy(bytes).into_owned());
                    }
                }
            }
            None
        }
        pub fn bytes_field(&mut self, wanted: u32) -> Option<&'a [u8]> {
            while let Some((field, _, value)) = self.next_field() {
                if field == wanted {
                    if let FieldValue::Bytes(bytes) = value {
                        return Some(bytes);
                    }
                }
            }
            None
        }
        pub fn varint_field(&mut self, wanted: u32) -> Option<u64> {
            while let Some((field, _, value)) = self.next_field() {
                if field == wanted {
                    if let FieldValue::Varint(v) = value {
                        return Some(v);
                    }
                }
            }
            None
        }
    }
    #[allow(dead_code)]
    pub enum FieldValue<'a> {
        Varint(u64),
        Bytes(&'a [u8]),
    }
}

pub(crate) fn grpc_web_frame(payload: &[u8], trailer: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(if trailer { 0x80 } else { 0x00 });
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Raw gRPC request-body cap for the service APIs (daemon
/// api + v2ray_api): control messages are small; anything
/// past 1 MiB is a flood/bug, the stream is closed and
/// counted instead of buffering unboundedly.
pub(crate) const SERVICE_BODY_CAP: usize = 1024 * 1024;

static SERVICE_BODY_OVERSIZED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[allow(dead_code)] // observability counter, read by tests/diagnostics
pub(crate) fn service_body_oversized_count() -> u64 {
    SERVICE_BODY_OVERSIZED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Append `chunk` to a raw request buffer under
/// `SERVICE_BODY_CAP`. False = over cap (counted); the
/// caller closes the stream without dispatching.
pub(crate) fn service_body_push(raw: &mut Vec<u8>, chunk: &[u8]) -> bool {
    if raw.len().saturating_add(chunk.len()) > SERVICE_BODY_CAP {
        SERVICE_BODY_OVERSIZED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return false;
    }
    raw.extend_from_slice(chunk);
    true
}

pub(crate) fn grpc_web_unframe(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
    body.get(5..5 + len).map(<[u8]>::to_vec)
}

#[doc(hidden)]
pub const GRPC_OK: i32 = 0;
pub(crate) const GRPC_UNIMPLEMENTED: i32 = 12;
pub(crate) const GRPC_UNAUTHENTICATED: i32 = 16;
#[doc(hidden)]
pub const GRPC_INVALID_ARGUMENT: i32 = 3;

/// Endpoint runtime status for the api Subscribe*Status
/// streams (adapter/vpn.go status shapes). The engine
/// records connecting/connected/error transitions in
/// endpoint_node; auth-pending is derived from the
/// endpoint's pending interactive-auth challenge broker.
/// tunnelInfo.dns carries the negotiated (server-pushed)
/// general resolvers retained in the endpoint's
/// dns_config.
#[derive(Debug, Clone, Default)]
pub struct EndpointStatusRecord {
    pub state: String,
    pub error: String,
    pub last_error: String,
    pub connected_since: u64,
    /// Address prefixes in netip.Prefix.String form.
    pub addresses: Vec<String>,
    /// Negotiated general DNS resolver IPs (tunnelInfo.dns).
    pub dns: Vec<String>,
    pub mtu: u32,
}

#[doc(hidden)]
pub const GRPC_FAILED_PRECONDITION: i32 = 9;

/// daemon resolveEndpoint: NotFound / InvalidArgument with
/// the official messages.
pub(crate) fn api_resolve_endpoint(
    engine: &ServiceManager,
    tag: &str,
    endpoint_type: &str,
    endpoint_name: &str,
) -> Result<(), (i32, String)> {
    match engine.options.endpoints.iter().find(|e| e.tag == tag) {
        None => Err((GRPC_NOT_FOUND_EARLY, format!("endpoint not found: {tag}"))),
        Some(endpoint) if endpoint.type_name() != endpoint_type => Err((
            GRPC_INVALID_ARGUMENT,
            format!("endpoint is not {endpoint_name}: {tag}"),
        )),
        Some(_) => Ok(()),
    }
}

/// daemon resolveTailscaleProvider (empty tag = first
/// tailscale endpoint, else "no Tailscale endpoint found").
pub(crate) fn api_resolve_tailscale_provider(
    engine: &ServiceManager,
    tag: &str,
) -> Result<(), (i32, String)> {
    if !tag.is_empty() {
        return api_resolve_endpoint(engine, tag, "tailscale", "Tailscale").map_err(|error| {
            match error {
                (GRPC_INVALID_ARGUMENT, _) => (
                    GRPC_FAILED_PRECONDITION,
                    "endpoint does not support tailscale".into(),
                ),
                other => other,
            }
        });
    }
    if engine
        .options
        .endpoints
        .iter()
        .any(|e| e.type_name() == "tailscale")
    {
        Ok(())
    } else {
        Err((GRPC_NOT_FOUND_EARLY, "no Tailscale endpoint found".into()))
    }
}

#[doc(hidden)]
pub const GRPC_NOT_FOUND_EARLY: i32 = 5;

pub(crate) fn api_request_endpoint_tag(request: &[u8]) -> String {
    proto_wire::Reader::new(request)
        .string_field(1)
        .unwrap_or_default()
}

#[cfg(test)]
mod body_cap_tests {
    use super::*;

    #[test]
    fn service_body_cap_counts_oversized() {
        let mut raw = Vec::new();
        assert!(service_body_push(&mut raw, &vec![0; SERVICE_BODY_CAP]));
        let before = service_body_oversized_count();
        assert!(!service_body_push(&mut raw, &[1]));
        assert_eq!(raw.len(), SERVICE_BODY_CAP, "oversized chunk not appended");
        assert_eq!(service_body_oversized_count(), before + 1);
    }
}
