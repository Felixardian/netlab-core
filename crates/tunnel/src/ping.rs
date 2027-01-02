//! ICMP echo forwarding through a platform ping socket
//! (official: sing-tun `ping/destination.go` + `ping/ping.go`,
//! used by the direct outbound's packet connection;
//! `constant/timeout.go` ICMPTimeout 10s, request table cap
//! `requestsLimit` 4096 in destination.go).
//!
//! One shared socket per address family: `SOCK_DGRAM` +
//! `IPPROTO_ICMP(V6)` (unprivileged ping socket, gated by
//! `net.ipv4.ping_group_range` on Linux), falling back to
//! `SOCK_RAW` (CAP_NET_RAW/root). The kernel rewrites the echo
//! identifier on ping sockets, so requests are tracked by a
//! locally allocated wire sequence per destination and the
//! original identifier/sequence are restored in the reply
//! packet handed back to the tun client.
//!
//! Deviations: only the direct outbound carries ICMP here;
//! proxy/endpoint outbounds return no reply (official carries
//! it as a packet connection where the protocol supports it).
//! Direct dialer options (bind_interface/routing_mark/netns)
//! are not applied beyond the global egress control
//! (`platform::protect_fd`: default mark, bind interface,
//! Android protect callback).

use common::{build_icmp_echo_packet, build_icmp_packet, msg, CoreError};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// constant/timeout.go ICMPTimeout.
const ICMP_TIMEOUT: Duration = Duration::from_secs(10);
/// sing-tun ping/destination.go requestsLimit.
const REQUESTS_LIMIT: usize = 4096;

struct Pending {
    reply: oneshot::Sender<Vec<u8>>,
    src: IpAddr,
    identifier: u16,
    sequence: u16,
    reply_kind: u8,
    created: Instant,
}

#[derive(Default)]
struct Family {
    socket: Option<std::sync::Arc<tokio::net::UdpSocket>>,
    pending: HashMap<(IpAddr, u16), Pending>,
}

fn families() -> &'static Mutex<[Family; 2]> {
    static FAMILIES: OnceLock<Mutex<[Family; 2]>> = OnceLock::new();
    FAMILIES.get_or_init(|| Mutex::new([Family::default(), Family::default()]))
}

fn next_wire_sequence() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_ping_socket(v6: bool) -> Result<std::net::UdpSocket, CoreError> {
    let (domain, protocol) = if v6 {
        (libc::AF_INET6, libc::IPPROTO_ICMPV6)
    } else {
        (libc::AF_INET, libc::IPPROTO_ICMP)
    };
    let mut last_error = None;
    for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW] {
        // SAFETY: plain socket creation; fd checked below.
        let fd = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            last_error = Some(std::io::Error::last_os_error());
            continue;
        }
        // Egress control (mark/bind/protect) so the ping itself
        // does not loop back into the tun, as for any dial.
        if let Err(error) = platform::protect_fd(fd) {
            // SAFETY: fd is the socket just created.
            unsafe { libc::close(fd) };
            return Err(msg(format!("icmp ping socket egress control: {error}")));
        }
        // SAFETY: fd ownership transfers to the UdpSocket.
        let socket = unsafe {
            use std::os::fd::FromRawFd;
            std::net::UdpSocket::from_raw_fd(fd)
        };
        socket
            .set_nonblocking(true)
            .map_err(|error| msg(format!("icmp ping socket nonblocking: {error}")))?;
        return Ok(socket);
    }
    Err(msg(format!(
        "icmp ping socket: {} (SOCK_DGRAM needs ping_group_range, SOCK_RAW needs CAP_NET_RAW/root)",
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    )))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_ping_socket(_v6: bool) -> Result<std::net::UdpSocket, CoreError> {
    Err(msg(
        "icmp echo forwarding via ping socket is only supported on Linux/Android",
    ))
}

/// Receiver loop for one family socket: match echo replies to
/// pending requests by (source, wire sequence) and deliver a
/// complete IP reply packet addressed to the tun client.
async fn receive_loop(v6: bool, socket: std::sync::Arc<tokio::net::UdpSocket>) {
    let mut buf = vec![0u8; 65575]; // 40 + 65535 max IPv6 packet
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(value) => value,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let message = &buf[..n];
        // SOCK_RAW IPv4 delivers the IP header; ping sockets
        // and raw IPv6 deliver the ICMP message only.
        let message = if !v6 && message.len() >= 20 && message[0] >> 4 == 4 {
            let ihl = (message[0] & 0x0f) as usize * 4;
            if ihl < 20 || ihl > message.len() {
                continue;
            }
            &message[ihl..]
        } else {
            message
        };
        // Echo replies plus informational replies paired
        // with forwarded non-echo requests (timestamp 14,
        // information 16, address-mask 18, node-info 140).
        let known_reply = if v6 {
            matches!(message.first(), Some(129 | 140))
        } else {
            matches!(message.first(), Some(0 | 14 | 16 | 18))
        };
        if message.len() < 8 || !known_reply || message[1] != 0 {
            continue;
        }
        let wire_sequence = u16::from_be_bytes([message[6], message[7]]);
        let pending = {
            let mut families = families().lock().unwrap();
            families[usize::from(v6)]
                .pending
                .remove(&(peer.ip(), wire_sequence))
        };
        if let Some(pending) = pending {
            if pending.reply_kind != message[0] {
                continue;
            }
            let packet = if matches!(message[0], 0 | 129) {
                build_icmp_echo_packet(
                    peer.ip(),
                    pending.src,
                    pending.identifier,
                    pending.sequence,
                    &message[8..],
                    true,
                )
            } else {
                let mut reply = message.to_vec();
                reply[4..6].copy_from_slice(&pending.identifier.to_be_bytes());
                reply[6..8].copy_from_slice(&pending.sequence.to_be_bytes());
                build_icmp_packet(peer.ip(), pending.src, &reply)
            };
            let _ = pending.reply.send(packet);
        }
    }
}

/// Forward one echo request; `Ok(None)` on timeout (the caller
/// must not synthesize a reply).
pub async fn icmp_echo(
    src: IpAddr,
    dst: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, CoreError> {
    let v6 = dst.is_ipv6();
    if src.is_ipv6() != v6 {
        return Ok(None);
    }
    let wire_sequence = next_wire_sequence();
    let (reply_tx, reply_rx) = oneshot::channel();
    let socket = {
        let mut families = families().lock().unwrap();
        let family = &mut families[usize::from(v6)];
        family
            .pending
            .retain(|_, pending| pending.created.elapsed() < ICMP_TIMEOUT);
        if family.pending.len() >= REQUESTS_LIMIT {
            return Ok(None);
        }
        if family.socket.is_none() {
            let std_socket = open_ping_socket(v6)?;
            let socket = tokio::net::UdpSocket::from_std(std_socket)
                .map_err(|error| msg(format!("icmp ping socket register: {error}")))?;
            let socket = std::sync::Arc::new(socket);
            runtime::spawn_scoped(receive_loop(v6, socket.clone()));
            family.socket = Some(socket);
        }
        family.pending.insert(
            (dst, wire_sequence),
            Pending {
                reply: reply_tx,
                src,
                identifier,
                sequence,
                reply_kind: if v6 { 129 } else { 0 },
                created: Instant::now(),
            },
        );
        family.socket.clone().unwrap()
    };
    // Identifier is rewritten by ping sockets; on raw sockets
    // it is carried as-is and ignored by the receiver.
    let mut message = Vec::with_capacity(8 + payload.len());
    message.extend_from_slice(&[if v6 { 128 } else { 8 }, 0, 0, 0]);
    message.extend_from_slice(&identifier.to_be_bytes());
    message.extend_from_slice(&wire_sequence.to_be_bytes());
    message.extend_from_slice(payload);
    if v6 {
        // ICMPv6 checksum needs the pseudo-header with the
        // socket's chosen source, unknown here; ping sockets
        // compute it in-kernel, raw sockets require it — a
        // zero checksum is filled by the kernel for both
        // IPPROTO_ICMPV6 socket types on Linux.
    } else {
        let sum = icmp_checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    if let Err(error) = socket.send_to(&message, (dst, 0)).await {
        families().lock().unwrap()[usize::from(v6)]
            .pending
            .remove(&(dst, wire_sequence));
        return Err(msg(format!("icmp echo send to {dst}: {error}")));
    }
    match tokio::time::timeout(ICMP_TIMEOUT, reply_rx).await {
        Ok(Ok(packet)) => Ok(Some(packet)),
        _ => {
            families().lock().unwrap()[usize::from(v6)]
                .pending
                .remove(&(dst, wire_sequence));
            Ok(None)
        }
    }
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Direct outbound ICMP flow port (sing-tun `ping.Port`):
/// port addresses are the unspecified addresses, forwarded
/// echo packets are originated from the ping socket and
/// replies are offered to attached return paths with the
/// NAT selector as identifier.
pub struct PingPort {
    returns: Mutex<Vec<Arc<dyn adapter::FlowReturn>>>,
}

pub fn ping_port() -> Arc<dyn adapter::FlowPort> {
    static PORT: OnceLock<Arc<PingPort>> = OnceLock::new();
    PORT.get_or_init(|| {
        Arc::new(PingPort {
            returns: Mutex::new(Vec::new()),
        })
    })
    .clone()
}

impl adapter::FlowPort for PingPort {
    fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        (
            Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        )
    }
    fn attach_return(&self, return_path: Arc<dyn adapter::FlowReturn>) -> Result<(), CoreError> {
        let mut returns = self.returns.lock().unwrap();
        if !returns.iter().any(|path| Arc::ptr_eq(path, &return_path)) {
            returns.push(return_path);
        }
        Ok(())
    }
    fn detach_return(&self, return_path: &Arc<dyn adapter::FlowReturn>) {
        self.returns
            .lock()
            .unwrap()
            .retain(|path| !Arc::ptr_eq(path, return_path));
    }
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), CoreError> {
        for packet in packets {
            // Non-echo ICMP (timestamp etc.) is originated
            // as-is on the ping/raw socket; known request/
            // reply pairs are tracked in the pending table
            // and replies offered to return paths.
            if parse_echo(packet).is_none() {
                if let Some((src, dst, message)) = parse_icmp_message(packet) {
                    ensure_ping_socket(dst.is_ipv6())?;
                    let returns = self.returns.lock().unwrap().clone();
                    runtime::spawn_scoped(async move {
                        if let Ok(Some(reply)) = icmp_forward_message(src, dst, &message).await {
                            for return_path in &returns {
                                if return_path.return_packet(&reply) {
                                    break;
                                }
                            }
                        }
                    });
                }
                continue;
            }
            let Some((src, dst, identifier, sequence, payload)) = parse_echo(packet) else {
                continue;
            };
            // Fail synchronously when no ping socket is
            // available so the dispatcher counts the drop
            // instead of silently losing the echo.
            ensure_ping_socket(dst.is_ipv6())?;
            let returns = self.returns.lock().unwrap().clone();
            runtime::spawn_scoped(async move {
                if let Ok(Some(reply)) = icmp_echo(src, dst, identifier, sequence, &payload).await {
                    for return_path in &returns {
                        if return_path.return_packet(&reply) {
                            break;
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

/// Forward one non-echo ICMP message through the direct
/// ping port. Known identifier-carrying request/reply pairs
/// (timestamp, information, address-mask, node-info) are
/// tracked like echo (wire sequence allocated locally,
/// identifier = dispatcher selector restored on reply);
/// other types are originated untracked. `Ok(None)` on
/// timeout/untracked — no fake reply.
pub async fn icmp_forward_message(
    src: IpAddr,
    dst: IpAddr,
    message: &[u8],
) -> Result<Option<Vec<u8>>, CoreError> {
    let v6 = dst.is_ipv6();
    ensure_ping_socket(v6)?;
    let reply_kind = match (v6, message.first()) {
        (false, Some(13)) => Some(14),
        (false, Some(15)) => Some(16),
        (false, Some(17)) => Some(18),
        (true, Some(139)) => Some(140),
        _ => None,
    };
    let socket = {
        let families = families().lock().unwrap();
        families[usize::from(v6)].socket.clone()
    };
    let Some(socket) = socket else {
        return Err(msg("icmp socket unavailable"));
    };
    let (Some(reply_kind), true) = (reply_kind, message.len() >= 8) else {
        socket
            .send_to(message, (dst, 0))
            .await
            .map_err(|error| msg(format!("icmp send to {dst}: {error}")))?;
        return Ok(None);
    };
    let identifier = u16::from_be_bytes([message[4], message[5]]);
    let sequence = u16::from_be_bytes([message[6], message[7]]);
    let wire_sequence = next_wire_sequence();
    let (reply_tx, reply_rx) = oneshot::channel();
    {
        let mut families = families().lock().unwrap();
        let family = &mut families[usize::from(v6)];
        family
            .pending
            .retain(|_, pending| pending.created.elapsed() < ICMP_TIMEOUT);
        if family.pending.len() >= REQUESTS_LIMIT {
            return Ok(None);
        }
        family.pending.insert(
            (dst, wire_sequence),
            Pending {
                reply: reply_tx,
                src,
                identifier,
                sequence,
                reply_kind,
                created: Instant::now(),
            },
        );
    }
    let mut wire = message.to_vec();
    wire[6..8].copy_from_slice(&wire_sequence.to_be_bytes());
    if !v6 {
        wire[2..4].copy_from_slice(&[0, 0]);
        let sum = icmp_checksum(&wire);
        wire[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    if let Err(error) = socket.send_to(&wire, (dst, 0)).await {
        families().lock().unwrap()[usize::from(v6)]
            .pending
            .remove(&(dst, wire_sequence));
        return Err(msg(format!("icmp send to {dst}: {error}")));
    }
    match tokio::time::timeout(ICMP_TIMEOUT, reply_rx).await {
        Ok(Ok(packet)) => Ok(Some(packet)),
        _ => {
            families().lock().unwrap()[usize::from(v6)]
                .pending
                .remove(&(dst, wire_sequence));
            Ok(None)
        }
    }
}

fn parse_icmp_message(packet: &[u8]) -> Option<(IpAddr, IpAddr, Vec<u8>)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 28 && packet[9] == 1 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let message = packet.get(ihl..)?;
            if message.len() < 4 {
                return None;
            }
            Some((
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                message.to_vec(),
            ))
        }
        6 if packet.len() >= 48 && packet[6] == 58 => {
            let message = packet.get(40..)?;
            if message.len() < 4 {
                return None;
            }
            let mut src = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&packet[24..40]);
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(src)),
                IpAddr::V6(std::net::Ipv6Addr::from(dst)),
                message.to_vec(),
            ))
        }
        _ => None,
    }
}

fn ensure_ping_socket(v6: bool) -> Result<(), CoreError> {
    let mut families = families().lock().unwrap();
    let family = &mut families[usize::from(v6)];
    if family.socket.is_none() {
        let std_socket = open_ping_socket(v6)?;
        let socket = tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|error| msg(format!("icmp ping socket register: {error}")))?;
        let socket = std::sync::Arc::new(socket);
        runtime::spawn_scoped(receive_loop(v6, socket.clone()));
        family.socket = Some(socket);
    }
    Ok(())
}

fn parse_echo(packet: &[u8]) -> Option<(IpAddr, IpAddr, u16, u16, Vec<u8>)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 28 && packet[9] == 1 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            let payload = packet.get(ihl..)?;
            if payload.len() < 8 || payload[0] != 8 || payload[1] != 0 {
                return None;
            }
            Some((
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                u16::from_be_bytes([payload[4], payload[5]]),
                u16::from_be_bytes([payload[6], payload[7]]),
                payload[8..].to_vec(),
            ))
        }
        6 if packet.len() >= 48 && packet[6] == 58 => {
            let payload = packet.get(40..)?;
            if payload.len() < 8 || payload[0] != 128 || payload[1] != 0 {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(src)),
                IpAddr::V6(std::net::Ipv6Addr::from(dst)),
                u16::from_be_bytes([payload[4], payload[5]]),
                u16::from_be_bytes([payload[6], payload[7]]),
                payload[8..].to_vec(),
            ))
        }
        _ => None,
    }
}
