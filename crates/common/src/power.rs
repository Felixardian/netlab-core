//! Process-lifetime activity counters. Never store destinations, packet contents
//! or identifiers here. A snapshot is relaxed and may straddle an event.
use std::cell::Cell;
use std::future::Future;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
}

macro_rules! counters {
    ($($id:ident => $field:ident),+ $(,)?) => {
        $(pub static $id: Counter = Counter(AtomicU64::new(0));)+

        #[derive(serde::Serialize)]
        pub struct Snapshot { $(pub $field: u64,)+ }

        pub fn snapshot() -> Snapshot {
            Snapshot { $($field: $id.0.load(Ordering::Relaxed),)+ }
        }
    };
}

counters! {
    TUN_READ => tun_read, TUN_WRITTEN => tun_written,
    TUN_READ_BYTES => tun_read_bytes, TUN_WRITTEN_BYTES => tun_written_bytes,
    DNS_QUERY => dns_query,
    TUN_DNS_READ => tun_dns_read, TUN_DNS_WRITTEN => tun_dns_written,
    TUN_TCP_READ => tun_tcp_read, TUN_TCP_WRITTEN => tun_tcp_written,
    TUN_UDP_READ => tun_udp_read, TUN_UDP_WRITTEN => tun_udp_written,
    TUN_ACK_READ => tun_ack_read, TUN_ACK_WRITTEN => tun_ack_written,
    TUN_WRITE_DROPPED => tun_write_dropped,
    TCP_KEEPALIVE => tcp_keepalive_generated, YAMUX_PING => yamux_ping_written,
    GRPC_PING => grpc_ping_attempts,
    DNS_PROBE => dns_reuse_probe_written,
DNS_UDP => dns_udp_sent, DNS_STREAM => dns_stream_written,
    DNS_HTTPS => dns_https_submitted, DNS_QUIC => dns_quic_submitted,
    PROBE => probe_started, PROBE_HEAD => probe_head_written,
    DIAL => dial_attempts, DIAL_FAIL => dial_failures, DIAL_TIMEOUT => dial_timeouts,
    TLS => tls_attempts, TLS_FAIL => tls_failures, TLS_TIMEOUT => tls_timeouts,
    SUPPRESSED => dial_suppressed, OPEN => circuit_opened,
    HALF_OPEN => circuit_half_open, RECOVER => circuit_recovered,
    EVICTED => circuit_evicted,
}

// No allocation or per-flow state in the packet path. Treat fragments, IPv6
// extension headers and malformed headers as unclassified. Port 53 and pure
// ACK labels are subsets, not extra packets. ACKs do not imply keepalives.
#[derive(Debug, PartialEq, Eq)]
enum Class {
    Udp(bool),
    Tcp(bool, bool),
    Other,
}

fn classify(p: &[u8]) -> Class {
    let (start, proto) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 && p[6] & 0x3f == 0 && p[7] == 0 => {
            let start = usize::from(p[0] & 15) * 4;
            if start < 20 || usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len() {
                return Class::Other;
            }
            (start, p[9])
        }
        Some(6)
            if p.len() >= 40 && usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 == p.len() =>
        {
            (40, p[6])
        }
        _ => return Class::Other,
    };
    let Some(t) = p.get(start..).filter(|t| t.len() >= 8) else {
        return Class::Other;
    };
    let dns = t[..2] == [0, 53] || t[2..4] == [0, 53];
    match proto {
        17 if usize::from(u16::from_be_bytes([t[4], t[5]])) == t.len() => Class::Udp(dns),
        6 if t.len() >= 20 => {
            let header = usize::from(t[12] >> 4) * 4;
            if !(20..=t.len()).contains(&header) {
                return Class::Other;
            }
            Class::Tcp(dns, header == t.len() && t[13] == 0x10)
        }
        _ => Class::Other,
    }
}

pub fn tun_packet(packet: &[u8], read: bool) {
    let count = |a: &Counter, b: &Counter| if read { a.inc() } else { b.inc() };
    count(&TUN_READ, &TUN_WRITTEN);
    // Packet count alone cannot separate a small-packet loop
    // (huge count, tiny bytes) from real bulk traffic; the
    // diagnostic sampler reports both rates per second.
    if read {
        TUN_READ_BYTES.add(packet.len() as u64);
    } else {
        TUN_WRITTEN_BYTES.add(packet.len() as u64);
    }
    let dns = match classify(packet) {
        Class::Udp(dns) => {
            count(&TUN_UDP_READ, &TUN_UDP_WRITTEN);
            dns
        }
        Class::Tcp(dns, ack) => {
            count(&TUN_TCP_READ, &TUN_TCP_WRITTEN);
            if ack {
                count(&TUN_ACK_READ, &TUN_ACK_WRITTEN);
            }
            dns
        }
        Class::Other => false,
    };
    if dns {
        count(&TUN_DNS_READ, &TUN_DNS_WRITTEN);
    }
}

// Classify at the operation, before any context is added to errors. A nested
// leaf owns its own evidence. Never infer dial failure from arbitrary strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Connect,
    Tls,
}

tokio::task_local! {
    static FAILURE: Cell<Option<Failure>>;
}

pub async fn observe<F: Future>(op: F) -> (F::Output, Option<Failure>) {
    FAILURE
        .scope(Cell::new(None), async {
            let result = op.await;
            (result, FAILURE.with(Cell::get))
        })
        .await
}

pub fn dial_failed(error: &std::io::Error) {
    DIAL_FAIL.inc();
    match error.kind() {
        ErrorKind::TimedOut => DIAL_TIMEOUT.inc(),
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkDown
        | ErrorKind::BrokenPipe => {}
        _ => return,
    }
    let _ = FAILURE.try_with(|v| v.set(Some(Failure::Connect)));
}

pub fn tls_failed(timeout: bool) {
    TLS_FAIL.inc();
    if timeout {
        TLS_TIMEOUT.inc();
    }
    let _ = FAILURE.try_with(|v| v.set(Some(Failure::Tls)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_fragments_and_ack_subsets() {
        let mut p = [0u8; 40];
        p[0] = 0x45;
        p[3] = 40;
        p[9] = 6;
        p[21] = 53;
        p[32] = 0x50;
        p[33] = 0x10;
        assert_eq!(classify(&p), Class::Tcp(true, true));
        p[33] = 0x12;
        assert_eq!(classify(&p), Class::Tcp(true, false));
        p[6] = 0x20;
        assert_eq!(classify(&p), Class::Other);
        p[6] = 0;
        p[0] = 0x4f;
        assert_eq!(classify(&p), Class::Other);
        let mut v6 = [0u8; 48];
        v6[0] = 0x60;
        v6[5] = 8;
        v6[6] = 17;
        v6[43] = 53;
        v6[45] = 8;
        assert_eq!(classify(&v6), Class::Udp(true));
        for len in 0..v6.len() {
            assert_eq!(classify(&v6[..len]), Class::Other);
        }
        v6[6] = 44;
        assert_eq!(classify(&v6), Class::Other);
    }
}
