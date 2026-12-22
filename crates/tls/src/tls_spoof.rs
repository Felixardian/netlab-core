//! TLS spoof (official: `common/tlsspoof`, option/tls.go
//! `spoof`/`spoof_method`, option/rule_action.go route
//! `tls_spoof`/`tls_spoof_method`): before the real
//! ClientHello is written, inject a fake ClientHello
//! carrying a decoy SNI as a raw TCP segment on the same
//! connection (same 4-tuple), crafted so the peer's TCP
//! stack discards it while an on-path DPI middlebox sees
//! the decoy SNI first. Discard methods:
//!
//! - `wrong-sequence`: sequence number shifted back by the
//!   payload length, so the segment is entirely below the
//!   peer's rcv_nxt (an old duplicate) and is dropped.
//! - `wrong-checksum`: correct sequence/ack, deliberately
//!   wrong TCP checksum; the peer drops it at checksum
//!   verification.
//! - `wrong-ack`: ack number one past the peer's snd_nxt
//!   (acks data never sent); the peer answers a challenge
//!   ACK and drops the segment (RFC 9293 §3.10.7.4).
//! - `wrong-md5`: a TCP MD5 signature option (RFC 2385)
//!   with a zero digest; a peer without an MD5 security
//!   association for the connection drops the segment.
//! - `wrong-timestamp`: a TCP timestamp option with an
//!   ancient TSval; PAWS (RFC 7323) drops it as stale.
//!   Requires timestamps negotiated on the connection —
//!   without them the peer might ignore the option and
//!   accept the payload, so that case errors explicitly
//!   instead of corrupting the stream.
//!
//! Linux/Android only: the current sequence/ack numbers
//! are read with TCP_REPAIR/TCP_QUEUE_SEQ (needs
//! CAP_NET_ADMIN) and the segment is sent on a SOCK_RAW
//! socket (needs CAP_NET_RAW); both failures error
//! explicitly naming the capability, never silently skip
//! the injection. The fake hello is derived from the real
//! one (SNI replaced, lengths adjusted) when the first
//! write is a parseable ClientHello, so its fingerprint
//! matches the real hello; otherwise a synthetic hello
//! carrying the decoy SNI is built.

use common::{msg, BoxStream, CoreError};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoofMethod {
    WrongSequence,
    WrongChecksum,
    WrongAck,
    WrongMd5,
    WrongTimestamp,
}

impl SpoofMethod {
    pub fn parse(name: &str) -> Result<Self, CoreError> {
        Ok(match name {
            // common/tlsspoof ParseOptions: an empty method
            // defaults to wrong-sequence.
            "" | "wrong-sequence" => SpoofMethod::WrongSequence,
            "wrong-checksum" => SpoofMethod::WrongChecksum,
            "wrong-ack" => SpoofMethod::WrongAck,
            "wrong-md5" => SpoofMethod::WrongMd5,
            "wrong-timestamp" => SpoofMethod::WrongTimestamp,
            other => return Err(msg(format!("tls_spoof: unknown method: {other}"))),
        })
    }

    pub fn name(&self) -> &'static str {
        match self {
            SpoofMethod::WrongSequence => "wrong-sequence",
            SpoofMethod::WrongChecksum => "wrong-checksum",
            SpoofMethod::WrongAck => "wrong-ack",
            SpoofMethod::WrongMd5 => "wrong-md5",
            SpoofMethod::WrongTimestamp => "wrong-timestamp",
        }
    }
}

/// Validate the (spoof, spoof_method) pair exactly as
/// common/tlsspoof ParseOptions does, plus the decoy SNI
/// being a plausible hostname (it is written into a
/// ClientHello server_name, so an IP or garbage would
/// produce a hello no DPI parses as intended).
pub fn parse_options(
    spoof: &str,
    method: &str,
) -> Result<Option<(String, SpoofMethod)>, CoreError> {
    if spoof.is_empty() {
        if !method.is_empty() {
            return Err(msg("spoof_method requires spoof"));
        }
        return Ok(None);
    }
    let method = SpoofMethod::parse(method)?;
    if spoof.len() > 253
        || spoof.parse::<IpAddr>().is_ok()
        || !spoof.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return Err(msg(format!(
            "tls_spoof: invalid spoof server name: {spoof}"
        )));
    }
    Ok(Some((spoof.to_string(), method)))
}

// ---- fake ClientHello construction ----

fn sni_extension(fake_sni: &str) -> Vec<u8> {
    let mut ext = Vec::with_capacity(9 + fake_sni.len());
    ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
    ext.extend_from_slice(&((5 + fake_sni.len()) as u16).to_be_bytes());
    ext.extend_from_slice(&((3 + fake_sni.len()) as u16).to_be_bytes()); // list len
    ext.push(0); // host_name
    ext.extend_from_slice(&(fake_sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(fake_sni.as_bytes());
    ext
}

/// Replace the SNI of a real ClientHello record with the
/// decoy, adjusting extension/handshake/record lengths.
/// Returns None when the buffer is not a single complete
/// ClientHello record with an SNI extension (the caller
/// then builds a synthetic hello).
fn hello_with_fake_sni(real: &[u8], fake_sni: &str) -> Option<Vec<u8>> {
    if real.len() < 5 || real[0] != 22 {
        return None;
    }
    let record_len = u16::from_be_bytes([real[3], real[4]]) as usize;
    let record = real.get(5..5 + record_len)?;
    if record.first() != Some(&1) || record.len() < 4 {
        return None;
    }
    let handshake_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    if 4 + handshake_len > record.len() {
        return None;
    }
    // ClientHello body: version(2) random(32) session id,
    // cipher suites, compression methods, extensions.
    let mut pos = 4 + 2 + 32;
    let sid_len = *record.get(pos)? as usize;
    pos += 1 + sid_len;
    let cipher_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let comp_len = *record.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len_at = pos;
    let ext_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos + ext_len;
    if ext_end > record.len() {
        return None;
    }
    let mut cursor = pos;
    while cursor + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[cursor], record[cursor + 1]]);
        let data_len = u16::from_be_bytes([record[cursor + 2], record[cursor + 3]]) as usize;
        let ext_total = 4 + data_len;
        if cursor + ext_total > ext_end {
            return None;
        }
        if ext_type == 0 {
            let fake_ext = sni_extension(fake_sni);
            let delta = fake_ext.len() as isize - ext_total as isize;
            let new_record_len = (record_len as isize + delta) as usize;
            if new_record_len > u16::MAX as usize {
                return None;
            }
            let mut out = Vec::with_capacity(5 + new_record_len);
            out.extend_from_slice(&real[..5]);
            out[3..5].copy_from_slice(&(new_record_len as u16).to_be_bytes());
            out.extend_from_slice(&record[..cursor]);
            out.extend_from_slice(&fake_ext);
            out.extend_from_slice(&record[cursor + ext_total..]);
            // Handshake length and extensions length.
            let new_handshake_len = (handshake_len as isize + delta) as usize;
            out[5 + 1..5 + 4].copy_from_slice(&(new_handshake_len as u32).to_be_bytes()[1..]);
            let new_ext_len = (ext_len as isize + delta) as usize;
            out[5 + ext_len_at..5 + ext_len_at + 2]
                .copy_from_slice(&(new_ext_len as u16).to_be_bytes());
            return Some(out);
        }
        cursor += ext_total;
    }
    None
}

/// Synthetic TLS 1.2 ClientHello carrying only the decoy
/// SNI (plus the extensions a DPI expects to see), used
/// when the real first write is not a parseable hello
/// (fragmented write, non-TLS payload, disable_sni).
fn synthetic_hello(fake_sni: &str) -> Vec<u8> {
    let mut extensions = sni_extension(fake_sni);
    // supported_versions: TLS 1.3, TLS 1.2
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // signature_algorithms
    extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
    ]);
    // supported_groups: x25519, secp256r1, secp384r1
    extensions.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats: uncompressed
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // ALPN: h2, http/1.1
    extensions.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);
    let ciphers: [u16; 8] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
    ];
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy version
    body.extend_from_slice(&crate::tls13::rand_bytes(32));
    body.push(0); // session id
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cipher in ciphers {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut out = vec![22, 0x03, 0x01];
    out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    out.push(1); // client_hello
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&body);
    out
}

pub fn fake_client_hello(real_first_write: &[u8], fake_sni: &str) -> Vec<u8> {
    hello_with_fake_sni(real_first_write, fake_sni).unwrap_or_else(|| synthetic_hello(fake_sni))
}

// ---- raw TCP segment construction ----

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.push(0);
            pseudo.push(6); // TCP
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
        _ => return 0,
    }
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// One crafted segment for `method`, given the connection's
/// real next sequence (`snd_nxt`) and ack (`rcv_nxt`)
/// numbers. Returns the TCP segment (header + payload);
/// the IPv4 header is added by `ipv4_packet`, IPv6 raw
/// sockets let the kernel build it.
pub fn build_segment(
    src: SocketAddr,
    dst: SocketAddr,
    snd_nxt: u32,
    rcv_nxt: u32,
    window: u16,
    method: SpoofMethod,
    payload: &[u8],
) -> Vec<u8> {
    let (seq, ack) = match method {
        SpoofMethod::WrongSequence => (snd_nxt.wrapping_sub(payload.len() as u32), rcv_nxt),
        SpoofMethod::WrongAck => (snd_nxt, rcv_nxt.wrapping_add(1)),
        _ => (snd_nxt, rcv_nxt),
    };
    let mut options: Vec<u8> = Vec::new();
    match method {
        SpoofMethod::WrongMd5 => {
            options.push(19); // TCP MD5 signature
            options.push(18);
            options.extend_from_slice(&[0u8; 16]);
        }
        SpoofMethod::WrongTimestamp => {
            options.push(8); // timestamps
            options.push(10);
            options.extend_from_slice(&1u32.to_be_bytes()); // ancient TSval
            options.extend_from_slice(&0u32.to_be_bytes()); // TSecr
        }
        _ => {}
    }
    while !options.len().is_multiple_of(4) {
        options.push(1); // NOP padding
    }
    let header_len = 20 + options.len();
    let mut segment = Vec::with_capacity(header_len + payload.len());
    segment.extend_from_slice(&src.port().to_be_bytes());
    segment.extend_from_slice(&dst.port().to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push(((header_len / 4) as u8) << 4);
    segment.push(0x18); // PSH + ACK
    segment.extend_from_slice(&window.to_be_bytes());
    segment.extend_from_slice(&[0, 0]); // checksum, filled below
    segment.extend_from_slice(&[0, 0]); // urgent pointer
    segment.extend_from_slice(&options);
    segment.extend_from_slice(payload);
    let mut sum = tcp_checksum(src.ip(), dst.ip(), &segment);
    if method == SpoofMethod::WrongChecksum {
        sum ^= 0xffff;
    }
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// Wrap a TCP segment in an IPv4 header (IP_HDRINCL raw
/// socket form).
pub fn ipv4_packet(src: SocketAddr, dst: SocketAddr, segment: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        return segment.to_vec();
    };
    let total = 20 + segment.len();
    let mut packet = Vec::with_capacity(total);
    packet.push(0x45); // IPv4, 20-byte header
    packet.push(0); // DSCP/ECN
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&crate::tls13::rand_bytes(2)); // identification
    packet.extend_from_slice(&[0x40, 0x00]); // DF, no fragment offset
    packet.push(64); // TTL
    packet.push(6); // TCP
    packet.extend_from_slice(&[0, 0]); // header checksum
    packet.extend_from_slice(&src_ip.octets());
    packet.extend_from_slice(&dst_ip.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(segment);
    packet
}

// ---- Linux injection ----

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};

    // linux/tcp.h + linux/in.h values not all in libc.
    const TCP_REPAIR: i32 = 19;
    const TCP_REPAIR_QUEUE: i32 = 20;
    const TCP_QUEUE_SEQ: i32 = 21;
    const TCP_SEND_QUEUE: i32 = 1;
    const TCP_RECV_QUEUE: i32 = 2;
    const TCP_INFO: i32 = 11;
    const TCPI_OPT_TIMESTAMPS: u8 = 1;
    const IP_HDRINCL: i32 = 3;

    fn last_error(what: &str) -> io::Error {
        let err = io::Error::last_os_error();
        let hint = match err.raw_os_error() {
            Some(libc::EPERM) | Some(libc::EACCES) => {
                " (tls_spoof needs CAP_NET_RAW for the raw socket and CAP_NET_ADMIN for TCP_REPAIR sequence readout)"
            }
            _ => "",
        };
        io::Error::new(err.kind(), format!("tls_spoof: {what}: {err}{hint}"))
    }

    fn setsockopt_int(fd: i32, level: i32, name: i32, value: i32, what: &str) -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const i32 as *const libc::c_void,
                4,
            )
        };
        if rc != 0 {
            return Err(last_error(what));
        }
        Ok(())
    }

    fn getsockopt_u32(fd: i32, level: i32, name: i32, what: &str) -> io::Result<u32> {
        let mut value: u32 = 0;
        let mut len: libc::socklen_t = 4;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut u32 as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(last_error(what));
        }
        Ok(value)
    }

    fn sock_addr(fd: i32, peer: bool) -> io::Result<SocketAddr> {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let rc = unsafe {
            if peer {
                libc::getpeername(
                    fd,
                    &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut len,
                )
            } else {
                libc::getsockname(
                    fd,
                    &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut len,
                )
            }
        };
        if rc != 0 {
            return Err(last_error(if peer { "getpeername" } else { "getsockname" }));
        }
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let sin = unsafe { &*(&storage as *const _ as *const libc::sockaddr_in) };
                Ok(SocketAddr::from((
                    std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(&storage as *const _ as *const libc::sockaddr_in6) };
                Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    u32::from_be(sin6.sin6_flowinfo),
                    sin6.sin6_scope_id,
                )))
            }
            family => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("tls_spoof: unsupported socket family {family} (TCP over IPv4/IPv6 only)"),
            )),
        }
    }

    /// (snd_nxt, rcv_nxt) via TCP_REPAIR queue sequence
    /// readout; repair mode is always switched back off.
    fn queue_sequences(fd: i32) -> io::Result<(u32, u32)> {
        setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR, 1, "TCP_REPAIR on")?;
        let result = (|| {
            setsockopt_int(
                fd,
                libc::IPPROTO_TCP,
                TCP_REPAIR_QUEUE,
                TCP_SEND_QUEUE,
                "TCP_REPAIR_QUEUE send",
            )?;
            let snd_nxt =
                getsockopt_u32(fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ, "TCP_QUEUE_SEQ send")?;
            setsockopt_int(
                fd,
                libc::IPPROTO_TCP,
                TCP_REPAIR_QUEUE,
                TCP_RECV_QUEUE,
                "TCP_REPAIR_QUEUE recv",
            )?;
            let rcv_nxt =
                getsockopt_u32(fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ, "TCP_QUEUE_SEQ recv")?;
            Ok((snd_nxt, rcv_nxt))
        })();
        let off = setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR, 0, "TCP_REPAIR off");
        match (result, off) {
            (Ok(pair), Ok(())) => Ok(pair),
            (Err(err), _) => Err(err),
            (Ok(_), Err(err)) => Err(err),
        }
    }

    /// TCP_INFO options byte (offset 5) and snd_wnd
    /// (offset 232 when the kernel reports a long enough
    /// struct); defaults when unavailable.
    fn tcp_info(fd: i32) -> (u8, u16) {
        let mut buf = [0u8; 256];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_INFO,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 || len < 6 {
            return (0, 65535);
        }
        let options = buf[5];
        let window = if len >= 236 {
            let snd_wnd = u32::from_ne_bytes([buf[232], buf[233], buf[234], buf[235]]);
            if snd_wnd == 0 {
                65535
            } else {
                snd_wnd.min(65535) as u16
            }
        } else {
            65535
        };
        (options, window)
    }

    fn raw_socket(dst: SocketAddr, conn_fd: i32) -> io::Result<OwnedFd> {
        let family = if dst.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let fd = unsafe { libc::socket(family, libc::SOCK_RAW, libc::IPPROTO_TCP) };
        if fd < 0 {
            return Err(last_error("SOCK_RAW socket"));
        }
        // SAFETY: fd is a fresh socket owned by us.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        use std::os::fd::AsRawFd;
        let raw = owned.as_raw_fd();
        if dst.is_ipv4() {
            setsockopt_int(raw, libc::IPPROTO_IP, IP_HDRINCL, 1, "IP_HDRINCL")?;
        }
        // Inherit egress controls of the real connection so
        // the fake segment leaves the same way (SO_MARK /
        // SO_BINDTODEVICE); best effort — a failure here
        // must not block an otherwise usable injection.
        if let Ok(mark) = getsockopt_u32(conn_fd, libc::SOL_SOCKET, libc::SO_MARK, "SO_MARK") {
            if mark != 0 {
                let _ =
                    setsockopt_int(raw, libc::SOL_SOCKET, libc::SO_MARK, mark as i32, "SO_MARK");
            }
        }
        let mut device = [0u8; 16];
        let mut device_len = device.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                conn_fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                device.as_mut_ptr() as *mut libc::c_void,
                &mut device_len,
            )
        };
        if rc == 0 && device_len > 1 && device[0] != 0 {
            unsafe {
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    device.as_ptr() as *const libc::c_void,
                    device_len,
                );
            }
        }
        Ok(owned)
    }

    pub fn inject(fd: i32, fake_sni: &str, method: SpoofMethod, real: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let src = sock_addr(fd, false)?;
        let dst = sock_addr(fd, true)?;
        if src.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tls_spoof: connection has no local address (not connected)",
            ));
        }
        let (options, window) = tcp_info(fd);
        if method == SpoofMethod::WrongTimestamp && options & TCPI_OPT_TIMESTAMPS == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tls_spoof: wrong-timestamp requires TCP timestamps negotiated on the connection",
            ));
        }
        let payload = fake_client_hello(real, fake_sni);
        let (snd_nxt, rcv_nxt) = queue_sequences(fd)?;
        let segment = build_segment(src, dst, snd_nxt, rcv_nxt, window, method, &payload);
        let packet = if dst.is_ipv4() {
            ipv4_packet(src, dst, &segment)
        } else {
            // IPv6 raw TCP: the kernel builds the IPv6
            // header; our checksum (or deliberately wrong
            // one) is already in the segment.
            segment
        };
        let raw = raw_socket(dst, fd)?;
        let (storage, storage_len) = match dst {
            SocketAddr::V4(addr) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: addr.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*addr.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(addr) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: addr.port().to_be(),
                    sin6_flowinfo: addr.flowinfo().to_be(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: addr.ip().octets(),
                    },
                    sin6_scope_id: addr.scope_id(),
                };
                let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin6 as *const libc::sockaddr_in6 as *const u8,
                        &mut storage as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in6>(),
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        };
        let sent = unsafe {
            libc::sendto(
                raw.as_raw_fd(),
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                storage_len,
            )
        };
        if sent < 0 {
            return Err(last_error("raw sendto"));
        }
        if sent as usize != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("tls_spoof: raw sendto wrote {sent}/{} bytes", packet.len()),
            ));
        }
        Ok(())
    }
}

/// Inject the fake ClientHello on the connection behind
/// `fd` (the underlay TCP socket). Linux/Android only.
pub fn inject_fake_hello(
    fd: i32,
    fake_sni: &str,
    method: SpoofMethod,
    real_first_write: &[u8],
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::inject(fd, fake_sni, method, real_first_write)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (fd, fake_sni, method, real_first_write);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tls_spoof: raw-socket ClientHello injection is only supported on Linux/Android",
        ))
    }
}

/// Stream wrapper: on the first non-empty write, inject
/// the fake ClientHello on the underlay TCP connection,
/// then forward the real bytes unchanged. An injection
/// failure fails the write (and thus the handshake)
/// instead of silently sending the real hello unspoofed.
pub struct SpoofStream {
    inner: BoxStream,
    fd: i32,
    fake_sni: String,
    method: SpoofMethod,
    done: bool,
}

impl SpoofStream {
    pub fn new(inner: BoxStream, fd: i32, fake_sni: String, method: SpoofMethod) -> Self {
        Self {
            inner,
            fd,
            fake_sni,
            method,
            done: false,
        }
    }

    fn inject_once(&mut self, first_write: &[u8]) -> io::Result<()> {
        if self.done || first_write.is_empty() {
            return Ok(());
        }
        inject_fake_hello(self.fd, &self.fake_sni, self.method, first_write)?;
        self.done = true;
        Ok(())
    }
}

impl AsyncRead for SpoofStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SpoofStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.inject_once(buf) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Some(first) = bufs.iter().find(|buf| !buf.is_empty()) {
            if let Err(err) = self.inject_once(first) {
                return Poll::Ready(Err(err));
            }
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sni_of(hello: &[u8]) -> Option<String> {
        // Reuse the fragment splitter's parse shape: walk
        // to the SNI extension and read the host name.
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        let record = &hello[5..5 + record_len];
        let mut pos = 4 + 2 + 32;
        pos += 1 + record[pos] as usize;
        let cipher_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
        pos += 2 + cipher_len;
        pos += 1 + record[pos] as usize;
        let ext_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
        pos += 2;
        let end = pos + ext_len;
        while pos + 4 <= end {
            let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
            let data_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
            if ext_type == 0 {
                let name_len = u16::from_be_bytes([record[pos + 7], record[pos + 8]]) as usize;
                return Some(
                    String::from_utf8(record[pos + 9..pos + 9 + name_len].to_vec()).unwrap(),
                );
            }
            pos += 4 + data_len;
        }
        None
    }

    #[test]
    fn parse_options_validation() {
        assert!(parse_options("", "").unwrap().is_none());
        assert_eq!(
            parse_options("example.com", "").unwrap().unwrap().1,
            SpoofMethod::WrongSequence
        );
        assert!(parse_options("", "wrong-ack")
            .unwrap_err()
            .to_string()
            .contains("spoof_method requires spoof"));
        assert!(parse_options("example.com", "bogus").is_err());
        assert!(parse_options("127.0.0.1", "").is_err());
        assert!(parse_options("-bad-.example", "").is_err());
        for method in [
            "wrong-sequence",
            "wrong-checksum",
            "wrong-ack",
            "wrong-md5",
            "wrong-timestamp",
        ] {
            assert_eq!(SpoofMethod::parse(method).unwrap().name(), method);
        }
    }

    #[test]
    fn fake_hello_replaces_sni_and_fixes_lengths() {
        let real = synthetic_hello("real.example.org");
        assert_eq!(sni_of(&real).as_deref(), Some("real.example.org"));
        for fake in ["a.io", "much.longer.fake.example.com"] {
            let hello = fake_client_hello(&real, fake);
            assert_eq!(sni_of(&hello).as_deref(), Some(fake));
            let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            assert_eq!(hello.len(), 5 + record_len);
            let handshake_len = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
            assert_eq!(record_len, 4 + handshake_len);
        }
        // Non-hello first write: synthetic hello with decoy.
        let hello = fake_client_hello(b"GET / HTTP/1.1\r\n", "decoy.example");
        assert_eq!(sni_of(&hello).as_deref(), Some("decoy.example"));
    }

    #[test]
    fn segment_methods_craft_discardable_packets() {
        let src: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let dst: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let payload = synthetic_hello("decoy.example");
        let seq = |segment: &[u8]| u32::from_be_bytes(segment[4..8].try_into().unwrap());
        let ack = |segment: &[u8]| u32::from_be_bytes(segment[8..12].try_into().unwrap());
        let header_len = |segment: &[u8]| ((segment[12] >> 4) as usize) * 4;
        let checksum_ok = |segment: &[u8]| tcp_checksum(src.ip(), dst.ip(), segment) == 0;

        let segment = build_segment(
            src,
            dst,
            1000,
            2000,
            29200,
            SpoofMethod::WrongSequence,
            &payload,
        );
        assert_eq!(seq(&segment), 1000 - payload.len() as u32);
        assert_eq!(ack(&segment), 2000);
        assert!(checksum_ok(&segment));
        assert_eq!(&segment[header_len(&segment)..], &payload[..]);

        let segment = build_segment(
            src,
            dst,
            1000,
            2000,
            29200,
            SpoofMethod::WrongChecksum,
            &payload,
        );
        assert_eq!(seq(&segment), 1000);
        assert!(!checksum_ok(&segment));

        let segment = build_segment(src, dst, 1000, 2000, 29200, SpoofMethod::WrongAck, &payload);
        assert_eq!(seq(&segment), 1000);
        assert_eq!(ack(&segment), 2001);
        assert!(checksum_ok(&segment));

        let segment = build_segment(src, dst, 1000, 2000, 29200, SpoofMethod::WrongMd5, &payload);
        assert_eq!(header_len(&segment), 40);
        assert_eq!(&segment[20..22], &[19, 18]);
        assert!(checksum_ok(&segment));

        let segment = build_segment(
            src,
            dst,
            1000,
            2000,
            29200,
            SpoofMethod::WrongTimestamp,
            &payload,
        );
        assert_eq!(header_len(&segment), 32);
        assert_eq!(&segment[20..22], &[8, 10]);
        assert_eq!(u32::from_be_bytes(segment[22..26].try_into().unwrap()), 1);
        assert!(checksum_ok(&segment));

        // IPv4 wrapper: header checksum verifies, total
        // length covers header + segment.
        let packet = ipv4_packet(src, dst, &segment);
        assert_eq!(packet[0], 0x45);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            packet.len()
        );
        assert_eq!(checksum(&packet[..20]), 0);
        assert_eq!(&packet[20..], &segment[..]);

        // IPv6 segment checksum verifies against the v6
        // pseudo-header.
        let src6: SocketAddr = "[2001:db8::1]:12345".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let segment = build_segment(
            src6,
            dst6,
            7,
            9,
            29200,
            SpoofMethod::WrongSequence,
            &payload,
        );
        assert_eq!(tcp_checksum(src6.ip(), dst6.ip(), &segment), 0);
    }

    #[tokio::test]
    async fn spoof_stream_injects_once_before_first_write() {
        use tokio::io::AsyncWriteExt;
        // A real loopback TCP pair: injection needs
        // CAP_NET_RAW/CAP_NET_ADMIN, which the test
        // environment may or may not grant. Either the
        // fake segment is discarded by the peer stack and
        // the real bytes arrive intact, or the write fails
        // explicitly naming tls_spoof — never a silent
        // unspoofed write or corrupted stream.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let fd = {
            use std::os::fd::AsRawFd;
            client.as_raw_fd()
        };
        let mut stream: BoxStream = Box::pin(SpoofStream::new(
            Box::pin(client),
            fd,
            "decoy.example".into(),
            SpoofMethod::WrongChecksum,
        ));
        let hello = synthetic_hello("real.example.org");
        match stream.write_all(&hello).await {
            Ok(()) => {
                stream.flush().await.unwrap();
                let mut received = vec![0u8; hello.len()];
                tokio::io::AsyncReadExt::read_exact(&mut server, &mut received)
                    .await
                    .unwrap();
                assert_eq!(received, hello, "real hello must arrive intact");
                // Second write: no second injection attempt.
                stream.write_all(b"second").await.unwrap();
                let mut received = [0u8; 6];
                tokio::io::AsyncReadExt::read_exact(&mut server, &mut received)
                    .await
                    .unwrap();
                assert_eq!(&received, b"second");
            }
            Err(err) => {
                assert!(
                    err.to_string().contains("tls_spoof"),
                    "injection failure must be explicit: {err}"
                );
            }
        }
    }
}
