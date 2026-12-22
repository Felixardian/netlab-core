// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Most bytes a buffer callback may ask us to allocate.
/// Interface lists / owner names / DNS answers are far
/// below this; a host reporting INT_MAX must not trigger
/// a multi-GB allocation (E22).
pub(crate) const MAX_CALLBACK_BUFFER: i32 = 4 * 1024 * 1024;

/// Call a snprintf-style buffer callback, retrying once with the
/// host-reported size. Ok(None) = host reported no result (0).
pub(crate) fn call_buffer_callback(
    user_data: *mut c_void,
    call: impl Fn(*mut c_void, *mut c_char, i32) -> i32,
) -> Result<Option<String>, String> {
    let mut cap: i32 = 4096;
    for _ in 0..2 {
        let mut buf = vec![0u8; cap as usize];
        let needed = call(user_data, buf.as_mut_ptr() as *mut c_char, cap);
        if needed < 0 {
            return Err("host callback reported an error".to_string());
        }
        if needed == 0 {
            return Ok(None);
        }
        if needed > MAX_CALLBACK_BUFFER {
            return Err(format!(
                "host callback reported an implausible buffer size: {needed}"
            ));
        }
        if needed <= cap {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            return String::from_utf8(buf[..end].to_vec())
                .map(Some)
                .map_err(|_| "host callback returned invalid UTF-8".to_string());
        }
        cap = needed;
    }
    Err("host callback buffer size keeps growing".to_string())
}

/// Wait (bounded) until every held listen address can be bound
/// again. Tokio multi-thread runtime shutdown signals workers but
/// drops their tasks/sockets asynchronously; without this, stop
/// returned while clash_api/inbound listeners were still bound
/// and the immediate reload/restart failed with Address already
/// in use against its own previous instance. Probing binds and
/// immediately closes; SO_REUSEADDR is not set on the probe, and
/// a just-closed listener leaves no TIME_WAIT, so a successful
/// probe means the port is really free. Both TCP and UDP are
/// probed because listen_addrs does not record the protocol
/// (the unused protocol binds trivially).
/// `false` = some port still held at the budget deadline
/// (caller must report it, E7 — a restart may then fail to
/// bind against this instance's residual sockets).
pub(crate) fn wait_listen_ports_free(addrs: &[std::net::SocketAddr], budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    for addr in addrs {
        if addr.port() == 0 {
            continue;
        }
        loop {
            let tcp_free = std::net::TcpListener::bind(addr).is_ok();
            let udp_free = std::net::UdpSocket::bind(addr).is_ok();
            if tcp_free && udp_free {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    true
}
