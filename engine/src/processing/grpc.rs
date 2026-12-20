// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ================= gRPC unary =================
// `grpc_body.go`: only explicit `grpc_mode: "unary"` binary
// scripts buffer a gRPC body; they see one complete
// length-prefixed message. grpc-web trailer frames are kept by
// the transport and re-attached. Multi-message (streaming)
// bodies and ordinary body rewrites never touch gRPC framing.

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum GrpcFormat {
    Native,
    Web,
    WebText,
}

pub(crate) fn grpc_format(message: &HttpMessage) -> Option<GrpcFormat> {
    let content_type = message.header("content-type")?.to_ascii_lowercase();
    let base = content_type.split(';').next().unwrap_or("").trim();
    match base {
        "application/grpc" | "application/grpc+proto" | "application/grpc+json" => {
            Some(GrpcFormat::Native)
        }
        "application/grpc-web" | "application/grpc-web+proto" | "application/grpc-web+json" => {
            Some(GrpcFormat::Web)
        }
        "application/grpc-web-text"
        | "application/grpc-web-text+proto"
        | "application/grpc-web-text+json" => Some(GrpcFormat::WebText),
        _ => None,
    }
}

/// Split a unary gRPC body into (message frame, trailer frame).
/// None when not exactly one data message.
pub(crate) fn inspect_unary_grpc(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut frames: Vec<(u8, usize, usize)> = Vec::new(); // flag, start, end
    let mut pos = 0;
    while pos < body.len() {
        if pos + 5 > body.len() {
            return None;
        }
        let flag = body[pos];
        let len = u32::from_be_bytes([body[pos + 1], body[pos + 2], body[pos + 3], body[pos + 4]])
            as usize;
        let end = pos + 5 + len;
        if end > body.len() {
            return None;
        }
        frames.push((flag, pos, end));
        pos = end;
    }
    let data: Vec<_> = frames
        .iter()
        .filter(|(flag, _, _)| flag & 0x80 == 0)
        .collect();
    if data.len() != 1 {
        return None;
    }
    let (_, start, end) = *data[0];
    let trailer: Vec<u8> = frames
        .iter()
        .filter(|(flag, _, _)| flag & 0x80 != 0)
        .flat_map(|(_, start, end)| body[*start..*end].to_vec())
        .collect();
    Some((body[start..end].to_vec(), trailer))
}

pub(crate) fn decode_grpc_web_text(body: &[u8]) -> Option<Vec<u8>> {
    // grpc-web-text: base64 chunks, each independently padded.
    let text = std::str::from_utf8(body).ok()?;
    let mut out = Vec::new();
    let mut chunk = String::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        chunk.push(c);
        if c == '=' && chunk.len().is_multiple_of(4) {
            out.extend(option::base64_decode_strict(&chunk)?);
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        out.extend(option::base64_decode_strict(&chunk)?);
    }
    Some(out)
}

pub(crate) struct GrpcBody {
    pub(crate) format: GrpcFormat,
    pub(crate) original: Vec<u8>,
    pub(crate) trailer: Vec<u8>,
}

impl GrpcBody {
    /// When the message is unary gRPC, replace its body with the
    /// single script-visible frame. Compressed messages only
    /// accept gzip/deflate `Grpc-Encoding`.
    pub(crate) fn prepare(message: &mut HttpMessage) -> Option<Self> {
        let format = grpc_format(message)?;
        if let Some(encoding) = message.header("grpc-encoding") {
            let encoding = encoding.trim().to_ascii_lowercase();
            if !matches!(encoding.as_str(), "" | "identity" | "gzip" | "deflate") {
                return None;
            }
        }
        let raw = if format == GrpcFormat::WebText {
            decode_grpc_web_text(&message.body)?
        } else {
            message.body.clone()
        };
        let (frame, trailer) = inspect_unary_grpc(&raw)?;
        let original = std::mem::replace(&mut message.body, frame);
        Some(Self {
            format,
            original,
            trailer,
        })
    }

    /// Validate the script result is still one complete message
    /// in the same format, re-attach trailers, re-encode text.
    /// On failure the original body is restored.
    pub(crate) fn finish(self, message: &mut HttpMessage) -> Result<(), CoreError> {
        if grpc_format(message) != Some(self.format) {
            message.body = self.original;
            return Err(msg("script changed gRPC content-type format"));
        }
        let Some((frame, _)) = inspect_unary_grpc(&message.body) else {
            message.body = self.original;
            return Err(msg("script gRPC body is not a single complete message"));
        };
        let mut body = frame;
        body.extend_from_slice(&self.trailer);
        message.body = if self.format == GrpcFormat::WebText {
            base64_encode(&body).into_bytes()
        } else {
            body
        };
        Ok(())
    }
}

pub(crate) fn grpc_unary_script(rule: &CompiledRule<HttpScript>) -> bool {
    rule.options.grpc_mode == "unary" && rule.options.binary_body && rule.options.requires_body
}
