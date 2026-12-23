use super::tools::{
    accuracy_name, format_bitrate, nat_filtering_name, nat_mapping_name, parse_host_port,
    tools_runtime,
};
use super::{fatal, unimplemented, usage_err};
use std::process::ExitCode;

/// `api` client (cmd_api*.go). Official transport is native gRPC
/// (daemon.NewRemoteClient); this client speaks gRPC-Web to the
/// same api service (service/api web bridge), same methods,
/// payloads, secret (Authorization: Bearer) and --url/$BOX_API_URL
/// + --secret/$BOX_API_SECRET resolution. Deviation: transport.
struct ApiClient {
    host: String,
    port: u16,
    tls: bool,
    authority: String,
    secret: String,
    runtime: tokio::runtime::Runtime,
}

fn proto_varint(out: &mut Vec<u8>, mut value: u64) {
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

fn proto_string(out: &mut Vec<u8>, field: u32, value: &str) {
    if value.is_empty() {
        return;
    }
    proto_varint(out, ((field as u64) << 3) | 2);
    proto_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn proto_int64(out: &mut Vec<u8>, field: u32, value: i64) {
    if value == 0 {
        return;
    }
    proto_varint(out, (field as u64) << 3);
    proto_varint(out, value as u64);
}

fn proto_bool(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        proto_int64(out, field, 1);
    }
}

#[derive(Clone)]
enum ProtoValue {
    Varint(u64),
    Bytes(Vec<u8>),
}

/// Decode all fields: (field, varint value or bytes).
fn proto_fields(data: &[u8]) -> Vec<(u32, ProtoValue)> {
    type V = ProtoValue;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let read_varint = |pos: &mut usize| -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *data.get(*pos)?;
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
    };
    while pos < data.len() {
        let Some(key) = read_varint(&mut pos) else {
            break;
        };
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => match read_varint(&mut pos) {
                Some(v) => out.push((field, V::Varint(v))),
                None => break,
            },
            2 => {
                let Some(len) = read_varint(&mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + len].to_vec())));
                pos += len;
            }
            5 => {
                if pos + 4 > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + 4].to_vec())));
                pos += 4;
            }
            1 => {
                if pos + 8 > data.len() {
                    break;
                }
                out.push((field, V::Bytes(data[pos..pos + 8].to_vec())));
                pos += 8;
            }
            _ => break,
        }
    }
    out
}

fn proto_get_string(data: &[u8], field: u32) -> String {
    proto_fields(data)
        .into_iter()
        .find_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        })
        .unwrap_or_default()
}

fn proto_get_strings(data: &[u8], field: u32) -> Vec<String> {
    proto_fields(data)
        .into_iter()
        .filter_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        })
        .collect()
}

fn proto_get_int(data: &[u8], field: u32) -> i64 {
    proto_fields(data)
        .into_iter()
        .find_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Varint(n)) => Some(n as i64),
            _ => None,
        })
        .unwrap_or(0)
}

fn proto_get_messages(data: &[u8], field: u32) -> Vec<Vec<u8>> {
    proto_fields(data)
        .into_iter()
        .filter_map(|(f, v)| match (f == field, v) {
            (true, ProtoValue::Bytes(b)) => Some(b),
            _ => None,
        })
        .collect()
}

impl ApiClient {
    fn new(url: &str, secret: &str) -> Result<Self, String> {
        let url = if url.contains("://") {
            url.to_string()
        } else {
            format!("http://{url}")
        };
        let (scheme, rest) = url.split_once("://").unwrap();
        let tls = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(format!("unsupported API service URL scheme: {other}")),
        };
        let authority = rest.split('/').next().unwrap_or_default().to_string();
        let (host, port) = parse_host_port(&authority, if tls { 443 } else { 80 });
        Ok(Self {
            host,
            port,
            tls,
            authority,
            secret: secret.to_string(),
            runtime: tools_runtime()?,
        })
    }

    /// One gRPC-Web call; returns up to `want` response messages
    /// (streaming methods: the first `want`, then close).
    fn call(&self, method: &str, request: &[u8], want: usize) -> Result<Vec<Vec<u8>>, String> {
        let host = self.host.clone();
        let port = self.port;
        let tls = self.tls;
        let authority = self.authority.clone();
        let secret = self.secret.clone();
        let method = method.to_string();
        let request = request.to_vec();
        self.runtime.block_on(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| {
                    format!("failed to connect to API service at {authority}: {e}")
                })?;
            let mut stream: common::BoxStream = Box::pin(tcp);
            if tls {
                let tls_options = option::TlsOptions {
                    enabled: true,
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                };
                stream = tls::tls::tls_wrap(stream, &tls_options, &host)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let mut frame = vec![0u8];
            frame.extend_from_slice(&(request.len() as u32).to_be_bytes());
            frame.extend_from_slice(&request);
            let mut head = format!(
                "POST /daemon.StartedService/{method} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {}\r\nConnection: close\r\n",
                frame.len()
            );
            if !secret.is_empty() {
                head.push_str(&format!("Authorization: Bearer {secret}\r\n"));
            }
            head.push_str("\r\n");
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            stream
                .write_all(&frame)
                .await
                .map_err(|e| e.to_string())?;
            // Read incrementally until `want` data frames or EOF;
            // handle Content-Length and chunked bodies.
            let mut raw: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 16384];
            let mut messages: Vec<Vec<u8>> = Vec::new();
            let mut status = 0i32;
            let mut message = String::new();
            loop {
                if let Some(body) = http_body_so_far(&raw) {
                    let (msgs, trailer) = grpc_web_frames(&body);
                    messages = msgs;
                    if let Some(trailer) = trailer {
                        for line in trailer.lines() {
                            if let Some((name, value)) = line.split_once(':') {
                                match name.trim().to_ascii_lowercase().as_str() {
                                    "grpc-status" => {
                                        status = value.trim().parse().unwrap_or(0)
                                    }
                                    "grpc-message" => {
                                        message = percent_decode(value.trim())
                                    }
                                    _ => {}
                                }
                            }
                        }
                        break;
                    }
                    if messages.len() >= want {
                        break;
                    }
                }
                // Streaming follow (logs) reads until EOF;
                // bounded calls time out after 30s idle.
                let read_result = if want == usize::MAX {
                    stream.read(&mut chunk).await.map_err(|e| e.to_string())
                } else {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        stream.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(result) => result.map_err(|e| e.to_string()),
                        Err(_) => Err("API service request timeout".into()),
                    }
                };
                match read_result {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(e),
                }
            }
            if raw.is_empty() {
                return Err(format!(
                    "failed to connect to API service at {authority}: empty response"
                ));
            }
            if let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let code: u16 = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                if code != 200 {
                    return Err(format!("API service HTTP {code}: {}", head.lines().next().unwrap_or("")));
                }
                // Trailers may also arrive as HTTP headers.
                for line in head.lines().skip(1) {
                    if let Some((name, value)) = line.split_once(':') {
                        match name.trim().to_ascii_lowercase().as_str() {
                            "grpc-status" => status = value.trim().parse().unwrap_or(status),
                            "grpc-message" => message = percent_decode(value.trim()),
                            _ => {}
                        }
                    }
                }
            }
            if status != 0 {
                return Err(grpc_status_text(status, &message));
            }
            Ok(messages)
        })
    }

    fn unary(&self, method: &str, request: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self
            .call(method, request, 1)?
            .into_iter()
            .next()
            .unwrap_or_default())
    }
}

fn grpc_status_text(code: i32, message: &str) -> String {
    // cmd_api.go runAPI error mapping.
    let name = match code {
        1 => "Canceled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => "Unknown",
    };
    if code == 2 {
        message.to_string()
    } else if code == 12 {
        format!("{name}: {message} (client API version 7)")
    } else {
        format!("{name}: {message}")
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            u8::from_str_radix(&value[i + 1..i + 3], 16).ok()
        } else {
            None
        };
        if let Some(byte) = decoded {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HTTP/1.1 body bytes available so far (chunked decoded when
/// complete chunks are present).
fn http_body_so_far(raw: &[u8]) -> Option<Vec<u8>> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let body = &raw[head_end + 4..];
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            // Incomplete next chunk: return what is decoded so
            // far (streaming callers stop after `want` frames).
            let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
                return Some(out);
            };
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16)
                .ok()?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                return Some(out);
            }
            if rest.len() < size + 2 {
                return Some(out);
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
    }
    Some(body.to_vec())
}

/// gRPC-Web frames: (data messages, trailer text when present).
fn grpc_web_frames(body: &[u8]) -> (Vec<Vec<u8>>, Option<String>) {
    let mut messages = Vec::new();
    let mut pos = 0;
    while pos + 5 <= body.len() {
        let flag = body[pos];
        let len = u32::from_be_bytes(body[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + len > body.len() {
            break;
        }
        let payload = &body[pos + 5..pos + 5 + len];
        if flag & 0x80 != 0 {
            return (
                messages,
                Some(String::from_utf8_lossy(payload).into_owned()),
            );
        }
        messages.push(payload.to_vec());
        pos += 5 + len;
    }
    (messages, None)
}

fn format_bytes(bytes: u64) -> String {
    // sing common/byteformats FormatBytes (binary units).
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn block_lines(lines: &[(&str, String)]) -> String {
    // cmd_api_output.go blockWriter: label + ":" padded.
    let width = lines
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0)
        + 2;
    let mut out = String::new();
    for (label, value) in lines {
        out.push_str(label);
        out.push(':');
        out.push_str(&" ".repeat(width - label.len() - 1));
        out.push_str(value);
        out.push('\n');
    }
    out
}

pub(super) fn cmd_api(args: &[String]) -> ExitCode {
    // cmd_api.go: --url/--secret persistent flags (any position),
    // defaults $BOX_API_URL/$BOX_API_SECRET.
    let mut url = String::new();
    let mut secret = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--url" => match iter.next() {
                Some(v) => url = v.clone(),
                None => return usage_err("flag needs an argument: --url"),
            },
            "--secret" => match iter.next() {
                Some(v) => secret = v.clone(),
                None => return usage_err("flag needs an argument: --secret"),
            },
            _ => {
                if let Some(v) = arg.strip_prefix("--url=") {
                    url = v.to_string();
                } else if let Some(v) = arg.strip_prefix("--secret=") {
                    secret = v.to_string();
                } else {
                    rest.push(arg.clone());
                }
            }
        }
    }
    if url.is_empty() {
        url = std::env::var("BOX_API_URL").unwrap_or_default();
    }
    if secret.is_empty() {
        secret = std::env::var("BOX_API_SECRET").unwrap_or_default();
    }
    let Some(command) = rest.first().map(String::as_str) else {
        return usage_err(
            "api <version|status|logs|mode|group|outbounds|connection|stun|networkquality|ebpf|openconnect|openvpn|ikev2|tailscale|usbip> [--url URL] [--secret SECRET]",
        );
    };
    // Interactive / file-transfer subcommands not ported.
    let joined = rest.join(" ");
    for (prefix, why) in [
        (
            "tailscale ssh",
            "interactive SSH session over the api stream not ported",
        ),
        (
            "tailscale taildrop send",
            "taildrop file upload stream not ported",
        ),
        (
            "tailscale taildrop get",
            "taildrop file download stream not ported",
        ),
        ("usbip share", "USB device providing stream not ported"),
        (
            "openconnect auth",
            "interactive auth challenge response not ported",
        ),
        (
            "openvpn auth",
            "interactive auth challenge response not ported",
        ),
    ] {
        if joined == prefix || joined.starts_with(&format!("{prefix} ")) {
            return unimplemented(&format!("api {prefix}"), why);
        }
    }
    if url.is_empty() {
        return fatal("missing API service URL, set --url or BOX_API_URL");
    }
    let client = match ApiClient::new(&url, &secret) {
        Ok(client) => client,
        Err(e) => return fatal(&e),
    };
    match api_dispatch_cli(&client, command, &rest[1..]) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(e) => fatal(&e),
    }
}

fn api_dispatch_cli(client: &ApiClient, command: &str, args: &[String]) -> Result<String, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    match command {
        "version" => {
            let version = client.unary("GetVersion", &[])?;
            let api_version = proto_get_int(&version, 2);
            if api_version != 7 {
                eprintln!("warning: server API version {api_version}, client 7");
            }
            Ok(format!("{}\n", proto_get_string(&version, 1)))
        }
        "status" => {
            // cmd_api_status.go: SubscribeStatus second message
            // (rate), SubscribeServiceStatus, GetStartedAt.
            let mut request = Vec::new();
            proto_int64(&mut request, 1, 1_000_000_000);
            let statuses = client.call("SubscribeStatus", &request, 2)?;
            let status = statuses.last().cloned().unwrap_or_default();
            let service = client
                .call("SubscribeServiceStatus", &[], 1)
                .ok()
                .and_then(|m| m.into_iter().next())
                .unwrap_or_default();
            let started = client.unary("GetStartedAt", &[]).unwrap_or_default();
            let state = match proto_get_int(&service, 1) {
                0 => "idle",
                1 => "starting",
                2 => "started",
                3 => "stopping",
                4 => "fatal",
                _ => "",
            };
            let started_at = proto_get_int(&started, 1);
            let uptime = if started_at > 0 {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                format_go_duration((now_ms - started_at).max(0) / 1000)
            } else {
                String::new()
            };
            let traffic = proto_get_int(&status, 5) != 0;
            let connections = if traffic {
                format!(
                    "{} in / {} out",
                    proto_get_int(&status, 3),
                    proto_get_int(&status, 4)
                )
            } else {
                format!("- in / {} out", proto_get_int(&status, 4))
            };
            let (uplink, downlink) = if traffic {
                (
                    format!(
                        "{}/s ({} total)",
                        format_bytes(proto_get_int(&status, 6).max(0) as u64),
                        format_bytes(proto_get_int(&status, 8).max(0) as u64)
                    ),
                    format!(
                        "{}/s ({} total)",
                        format_bytes(proto_get_int(&status, 7).max(0) as u64),
                        format_bytes(proto_get_int(&status, 9).max(0) as u64)
                    ),
                )
            } else {
                (String::new(), String::new())
            };
            let mut lines = vec![
                ("State", state.to_string()),
                ("Uptime", uptime),
                (
                    "Memory",
                    format_bytes(proto_get_int(&status, 1).max(0) as u64),
                ),
                ("Goroutines", proto_get_int(&status, 2).to_string()),
                ("Connections", connections),
                ("Uplink", uplink),
                ("Downlink", downlink),
            ];
            if proto_get_int(&service, 1) == 4 {
                lines.push(("Error", proto_get_string(&service, 2)));
            }
            Ok(block_lines(&lines))
        }
        "logs" => {
            // cmd_api_logs.go: SubscribeLog; prints saved + live
            // until interrupted. --no-follow/-n prints the initial
            // reset batch only (deviation flag for scripting).
            let follow = !args.iter().any(|a| a == "--no-follow" || a == "-n");
            let messages = client.call("SubscribeLog", &[], if follow { usize::MAX } else { 1 })?;
            let mut out = String::new();
            for message in &messages {
                for entry in proto_get_messages(message, 1) {
                    out.push_str(&proto_get_string(&entry, 2));
                    out.push('\n');
                }
            }
            Ok(out)
        }
        "mode" => match sub {
            "list" => {
                let status = client.unary("GetClashModeStatus", &[])?;
                let current = proto_get_string(&status, 2);
                let mut out = String::new();
                for mode in proto_get_strings(&status, 1) {
                    if mode == current {
                        out.push_str(&format!("* {mode}\n"));
                    } else {
                        out.push_str(&format!("  {mode}\n"));
                    }
                }
                Ok(out)
            }
            "set" => {
                let Some(mode) = positional.get(1) else {
                    return Err("api mode set <mode>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 3, mode);
                client.unary("SetClashMode", &request)?;
                Ok(String::new())
            }
            _ => Err("api mode <list|set>".into()),
        },
        "group" => match sub {
            "list" => {
                let groups = client
                    .call("SubscribeGroups", &[], 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut out = String::new();
                for group in proto_get_messages(&groups, 1) {
                    out.push_str(&format!(
                        "{}\t{}\t{}\n",
                        proto_get_string(&group, 1),
                        proto_get_string(&group, 2),
                        proto_get_string(&group, 4)
                    ));
                }
                Ok(out)
            }
            "show" => {
                let Some(tag) = positional.get(1) else {
                    return Err("api group show <group>".into());
                };
                let groups = client
                    .call("SubscribeGroups", &[], 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                for group in proto_get_messages(&groups, 1) {
                    if proto_get_string(&group, 1) == tag.as_str() {
                        let mut out = block_lines(&[
                            ("Tag", proto_get_string(&group, 1)),
                            ("Type", proto_get_string(&group, 2)),
                            ("Selected", proto_get_string(&group, 4)),
                        ]);
                        for item in proto_get_messages(&group, 6) {
                            out.push_str(&format!(
                                "{}\t{}\t{}ms\n",
                                proto_get_string(&item, 1),
                                proto_get_string(&item, 2),
                                proto_get_int(&item, 4)
                            ));
                        }
                        return Ok(out);
                    }
                }
                Err(format!("group not found: {tag}"))
            }
            "select" => {
                let (Some(group), Some(outbound)) = (positional.get(1), positional.get(2)) else {
                    return Err("api group select <group> <outbound>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 1, group);
                proto_string(&mut request, 2, outbound);
                client.unary("SelectOutbound", &request)?;
                Ok(String::new())
            }
            "urltest" => {
                let Some(group) = positional.get(1) else {
                    return Err("api group urltest <group>".into());
                };
                let mut request = Vec::new();
                proto_string(&mut request, 1, group);
                client.unary("URLTest", &request)?;
                Ok(String::new())
            }
            _ => Err("api group <list|show|select|urltest>".into()),
        },
        "outbounds" => {
            let list = client
                .call("SubscribeOutbounds", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut out = String::new();
            for item in proto_get_messages(&list, 1) {
                out.push_str(&format!(
                    "{}\t{}\t{}ms\n",
                    proto_get_string(&item, 1),
                    proto_get_string(&item, 2),
                    proto_get_int(&item, 4)
                ));
            }
            Ok(out)
        }
        "connection" => match sub {
            "list" | "show" => {
                let mut request = Vec::new();
                proto_int64(&mut request, 1, 1_000_000_000);
                let events = client
                    .call("SubscribeConnections", &request, 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let mut out = String::new();
                for event in proto_get_messages(&events, 1) {
                    let Some(connection) = proto_get_messages(&event, 3).into_iter().next() else {
                        continue;
                    };
                    let id = proto_get_string(&connection, 1);
                    if sub == "show" {
                        let Some(want) = positional.get(1) else {
                            return Err("api connection show <id>".into());
                        };
                        if id != want.as_str() {
                            continue;
                        }
                        out.push_str(&block_lines(&[
                            ("ID", id),
                            ("Inbound", proto_get_string(&connection, 2)),
                            ("Network", proto_get_string(&connection, 5)),
                            ("Source", proto_get_string(&connection, 6)),
                            ("Destination", proto_get_string(&connection, 7)),
                            ("Domain", proto_get_string(&connection, 8)),
                            ("Outbound", proto_get_string(&connection, 11)),
                            (
                                "Uplink",
                                format_bytes(proto_get_int(&connection, 14).max(0) as u64),
                            ),
                            (
                                "Downlink",
                                format_bytes(proto_get_int(&connection, 15).max(0) as u64),
                            ),
                        ]));
                        return Ok(out);
                    }
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{}\n",
                        id,
                        proto_get_string(&connection, 5),
                        proto_get_string(&connection, 6),
                        if proto_get_string(&connection, 8).is_empty() {
                            proto_get_string(&connection, 7)
                        } else {
                            proto_get_string(&connection, 8)
                        },
                        proto_get_string(&connection, 11)
                    ));
                }
                if sub == "show" {
                    return Err("connection not found".into());
                }
                Ok(out)
            }
            "close" => {
                let Some(id) = positional.get(1) else {
                    return Err("api connection close <id>".into());
                };
                if id.as_str() == "all" {
                    client.unary("CloseAllConnections", &[])?;
                } else {
                    let mut request = Vec::new();
                    proto_string(&mut request, 1, id);
                    client.unary("CloseConnection", &request)?;
                }
                Ok(String::new())
            }
            _ => Err("api connection <list|show|close>".into()),
        },
        "stun" => {
            let server = flag_arg(args, "--server", "-s").unwrap_or_default();
            let outbound = flag_arg(args, "--outbound", "-o").unwrap_or_default();
            let mut request = Vec::new();
            proto_string(&mut request, 1, &server);
            proto_string(&mut request, 2, &outbound);
            let messages = client.call("StartSTUNTest", &request, usize::MAX)?;
            let last = messages.last().cloned().unwrap_or_default();
            let error = proto_get_string(&last, 7);
            if !error.is_empty() {
                return Err(error);
            }
            let mut out = format!(
                "External Address: {}\nLatency:          {} ms\n",
                proto_get_string(&last, 2),
                proto_get_int(&last, 3)
            );
            if proto_get_int(&last, 8) != 0 {
                out.push_str(&format!(
                    "NAT Mapping:      {}\nNAT Filtering:    {}\n",
                    nat_mapping_name(proto_get_int(&last, 4) as i32),
                    nat_filtering_name(proto_get_int(&last, 5) as i32)
                ));
            } else {
                out.push_str("NAT Type Detection: not supported by server\n");
            }
            Ok(out)
        }
        "networkquality" => {
            let mut request = Vec::new();
            proto_string(
                &mut request,
                1,
                &flag_arg(args, "--config-url", "").unwrap_or_default(),
            );
            proto_string(
                &mut request,
                2,
                &flag_arg(args, "--outbound", "-o").unwrap_or_default(),
            );
            proto_bool(&mut request, 3, args.iter().any(|a| a == "--serial"));
            proto_int64(
                &mut request,
                4,
                flag_arg(args, "--max-runtime", "")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            );
            proto_bool(&mut request, 5, args.iter().any(|a| a == "--http3"));
            let messages = client.call("StartNetworkQualityTest", &request, usize::MAX)?;
            let last = messages.last().cloned().unwrap_or_default();
            let error = proto_get_string(&last, 9);
            if !error.is_empty() {
                return Err(error);
            }
            Ok(format!(
                "Idle Latency:            {} ms\nDownload Capacity:       {:<20} Accuracy: {}\nUpload Capacity:         {:<20} Accuracy: {}\nDownload Responsiveness: {:<20} Accuracy: {}\nUpload Responsiveness:   {:<20} Accuracy: {}\n",
                proto_get_int(&last, 6),
                format_bitrate(proto_get_int(&last, 2)),
                accuracy_name(proto_get_int(&last, 10) as i32),
                format_bitrate(proto_get_int(&last, 3)),
                accuracy_name(proto_get_int(&last, 11) as i32),
                format!("{} RPM", proto_get_int(&last, 4)),
                accuracy_name(proto_get_int(&last, 12) as i32),
                format!("{} RPM", proto_get_int(&last, 5)),
                accuracy_name(proto_get_int(&last, 13) as i32),
            ))
        }
        "ebpf" => {
            let mut request = Vec::new();
            proto_bool(&mut request, 1, args.iter().any(|a| a == "--deep"));
            let response = client.unary("GetEBPFDiagnostics", &request)?;
            Ok(format!(
                "Schema Version: {}\nInbounds: {}\n",
                proto_get_int(&response, 3),
                proto_get_messages(&response, 1).len()
            ))
        }
        "openconnect" | "openvpn" | "ikev2" => {
            let method = match command {
                "openconnect" => "SubscribeOpenConnectStatus",
                "openvpn" => "SubscribeOpenVPNStatus",
                _ => "SubscribeIKEv2Status",
            };
            if sub == "cancel" {
                let cancel_method = if command == "openconnect" {
                    "CancelOpenConnectAuthChallenge"
                } else {
                    "CancelOpenVPNChallenge"
                };
                let mut request = Vec::new();
                proto_string(
                    &mut request,
                    1,
                    positional.get(1).map(|s| s.as_str()).unwrap_or(""),
                );
                client.unary(cancel_method, &request)?;
                return Ok(String::new());
            }
            let update = client
                .call(method, &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut out = String::new();
            for status in proto_get_messages(&update, 1) {
                out.push_str(&format!(
                    "{}\t{}\n",
                    proto_get_string(&status, 1),
                    proto_get_string(&status, 2)
                ));
            }
            Ok(out)
        }
        "tailscale" => api_tailscale_cli(client, args),
        "usbip" => {
            let update = client
                .call("SubscribeUSBIPServerStatus", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            Ok(format!("{}\n", String::from_utf8_lossy(&update)))
        }
        other => Err(format!("api: unknown command {other}")),
    }
}

fn flag_arg(args: &[String], name: &str, short: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name || (!short.is_empty() && arg == short) {
            return iter.next().cloned();
        }
        if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn format_go_duration(seconds: i64) -> String {
    // Go time.Duration.String for whole seconds.
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let (hours, minutes, secs) = (seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    if hours > 0 {
        format!("{hours}h{minutes}m{secs}s")
    } else {
        format!("{minutes}m{secs}s")
    }
}

fn api_tailscale_cli(client: &ApiClient, args: &[String]) -> Result<String, String> {
    // The tailscale api surface is not wired to the tsnet
    // sidecar endpoint yet; these calls surface the server's
    // NotFound/Unimplemented exactly.
    let sub = args.first().map(String::as_str).unwrap_or("");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let endpoint_tag = flag_arg(args, "--endpoint", "-e").unwrap_or_default();
    let tag_request = |extra: &[(&str, u32)]| {
        let mut request = Vec::new();
        proto_string(&mut request, 1, &endpoint_tag);
        for (value, field) in extra {
            proto_string(&mut request, *field, value);
        }
        request
    };
    match sub {
        "status" => {
            let update = client
                .call("SubscribeTailscaleStatus", &[], 1)?
                .into_iter()
                .next()
                .unwrap_or_default();
            Ok(format!("{}\n", String::from_utf8_lossy(&update)))
        }
        "logout" => {
            client.unary("TailscaleLogout", &tag_request(&[]))?;
            Ok(String::new())
        }
        "reauthenticate" => {
            client.unary("TailscaleReauthenticate", &tag_request(&[]))?;
            Ok(String::new())
        }
        "ping" => {
            let Some(peer) = positional.get(1) else {
                return Err("api tailscale ping <peer>".into());
            };
            let messages = client.call(
                "StartTailscalePing",
                &tag_request(&[(peer.as_str(), 2)]),
                usize::MAX,
            )?;
            Ok(format!("{} responses\n", messages.len()))
        }
        "exit-node" => match positional.get(1).map(|s| s.as_str()) {
            Some("set") => {
                let Some(peer) = positional.get(2) else {
                    return Err("api tailscale exit-node set <peer>".into());
                };
                client.unary(
                    "SetTailscaleExitNode",
                    &tag_request(&[(peer.as_str(), 2)]),
                )?;
                Ok(String::new())
            }
            Some("clear") => {
                client.unary("SetTailscaleExitNode", &tag_request(&[]))?;
                Ok(String::new())
            }
            _ => Err("api tailscale exit-node <list|set|clear> (list needs a started tailscale endpoint)".into()),
        },
        "certificate" => match positional.get(1).map(|s| s.as_str()) {
            Some("export") => {
                let Some(domain) = positional.get(2) else {
                    return Err("api tailscale certificate export <domain>".into());
                };
                let cert = client.unary(
                    "GetTailscaleCertificate",
                    &tag_request(&[(domain.as_str(), 2)]),
                )?;
                Ok(format!(
                    "{}{}",
                    proto_get_string(&cert, 1),
                    proto_get_string(&cert, 2)
                ))
            }
            _ => Err("api tailscale certificate <list|export>".into()),
        },
        "taildrop" => match positional.get(1).map(|s| s.as_str()) {
            Some("list") => {
                let inbox = client
                    .call("SubscribeTaildropInbox", &tag_request(&[]), 1)?
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                Ok(format!("{}\n", String::from_utf8_lossy(&inbox)))
            }
            Some("delete") => {
                for name in &positional[2..] {
                    client.unary(
                        "DeleteTaildropFile",
                        &tag_request(&[(name.as_str(), 2)]),
                    )?;
                }
                Ok(String::new())
            }
            _ => Err("api tailscale taildrop <list|delete|get|send|targets>".into()),
        },
        _ => Err("api tailscale <status|logout|reauthenticate|ping|exit-node|certificate|peer|taildrop|ssh>".into()),
    }
}
