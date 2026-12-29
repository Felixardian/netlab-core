use super::*;
use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};

const PF_SYSTEM: i32 = 32;
const SYSPROTO_CONTROL: i32 = 2;
const AF_SYS_CONTROL: u16 = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const UTUN_OPT_IFNAME: i32 = 2;
const AF_INET6_DARWIN: u32 = 30;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// Open a utun device (sing-tun tun_darwin.go openTun):
/// `requested` is "" (auto unit) or "utunN".
pub fn open_utun(requested: &str) -> Result<(std::fs::File, String), CoreError> {
    let unit: u32 = if requested.is_empty() {
        0
    } else if let Some(number) = requested.strip_prefix("utun") {
        number
            .parse::<u32>()
            .map(|n| n + 1)
            .map_err(|_| msg(format!("invalid utun interface name {requested:?}")))?
    } else {
        return Err(msg(format!(
            "darwin tun interface_name must be utunN, got {requested:?}"
        )));
    };
    // SAFETY: plain socket creation; fd owned by the File.
    let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(msg(format!(
            "open utun socket: {} (root required)",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: fd just created and owned here.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    let name = b"com.apple.net.utun_control";
    for (slot, byte) in info.ctl_name.iter_mut().zip(name.iter()) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: info is a valid ctl_info buffer.
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) } != 0 {
        return Err(msg(format!(
            "utun CTLIOCGINFO: {}",
            std::io::Error::last_os_error()
        )));
    }
    let address = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: PF_SYSTEM as u8,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: unit,
        sc_reserved: [0; 5],
    };
    // SAFETY: address is a valid sockaddr_ctl.
    if unsafe {
        libc::connect(
            fd,
            &address as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(msg(format!(
            "connect utun control: {} (root required)",
            std::io::Error::last_os_error()
        )));
    }
    let mut ifname = [0u8; 64];
    let mut len = ifname.len() as libc::socklen_t;
    // SAFETY: ifname/len are valid out-params.
    if unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    } != 0
    {
        return Err(msg(format!(
            "utun UTUN_OPT_IFNAME: {}",
            std::io::Error::last_os_error()
        )));
    }
    let end = ifname.iter().position(|b| *b == 0).unwrap_or(ifname.len());
    Ok((file, String::from_utf8_lossy(&ifname[..end]).into_owned()))
}

pub fn read_packet(file: &mut std::fs::File) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65535 + 4];
    match file.read(&mut buf) {
        Ok(n) if n > 4 => Some(buf[4..n].to_vec()),
        _ => None,
    }
}

pub fn write_packet(file: &mut std::fs::File, packet: &[u8]) -> bool {
    let family: u32 = if packet.first().map(|b| b >> 4) == Some(6) {
        AF_INET6_DARWIN
    } else {
        libc::AF_INET as u32
    };
    let mut framed = Vec::with_capacity(packet.len() + 4);
    framed.extend_from_slice(&family.to_be_bytes());
    framed.extend_from_slice(packet);
    file.write_all(&framed).is_ok()
}

/// Default gateway from `route -n get default`.
pub fn default_gateway(v6: bool) -> Option<IpAddr> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", if v6 { "-inet6" } else { "-inet" }, "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if let Some((_, value)) = line.trim().split_once("gateway:") {
            if let Ok(ip) = value.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

pub fn default_interface_name() -> String {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output();
    if let Ok(output) = output {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((_, value)) = line.trim().split_once("interface:") {
                return value.trim().to_string();
            }
        }
    }
    String::new()
}

fn sysctl_get(key: &str) -> Option<String> {
    let output = std::process::Command::new("sysctl")
        .args(["-n", key])
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

// sing-tun tun_darwin.go configure / stack_go_io_darwin.go start.
// Without the control-socket option, a newly opened utun normally
// pauses interface output after a single packet, before recvmsg_x
// can collect a burst. Keep 1/8 of SO_RCVBUF free and include the AF
// prefix. Limit only the native Go stack's own descriptor.
fn pending_packets(bytes: u32, mtu: u32) -> u32 {
    let frame = mtu.saturating_add(4);
    (bytes / 8 * 7 / frame).clamp(1, 64)
}

fn enable_receive_bursts(file: &std::fs::File, mtu: u32) -> Result<(), CoreError> {
    const UTUN_OPT_MAX_PENDING_PACKETS: i32 = 16;
    let fd = file.as_raw_fd();
    let size = std::mem::size_of::<u32>() as libc::socklen_t;
    let set = |level, name, value: u32| {
        // SAFETY: live, exclusively configured socket and one 32-bit value.
        unsafe { libc::setsockopt(fd, level, name, std::ptr::from_ref(&value).cast(), size) }
    };
    // A smaller kernel maximum is normal. Always size the packet
    // watermark from the actual buffer, never from the request.
    for mib in [8, 4, 2, 1] {
        if set(libc::SOL_SOCKET, libc::SO_RCVBUF, mib << 20) == 0 {
            break;
        }
    }
    let mut bytes = 0i32;
    let mut len = size;
    // SAFETY: both output pointers remain valid for the call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            std::ptr::from_mut(&mut bytes).cast(),
            &mut len,
        )
    };
    let available = if rc == 0 && len == size && bytes > 0 {
        bytes as u32
    } else {
        512 << 10
    };
    if set(
        SYSPROTO_CONTROL,
        UTUN_OPT_MAX_PENDING_PACKETS,
        pending_packets(available, mtu),
    ) != 0
    {
        return Err(msg(format!(
            "utun UTUN_OPT_MAX_PENDING_PACKETS: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn receive_bursts_fit_the_actual_socket() {
    assert_eq!(pending_packets(512 << 10, 1500), 64);
    assert_eq!(pending_packets(512 << 10, 65535), 6);
    assert_eq!(pending_packets(1 << 20, 65535), 13);
    assert_eq!(pending_packets(8 << 20, 65535), 64);
    assert_eq!(pending_packets(0, u32::MAX), 1);
    assert_eq!(pending_packets(16 * 1024, 1500), 9);
}

pub struct DarwinTunPlatform;

impl TunPlatform for DarwinTunPlatform {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        self.open_tun_batched(tag, options, None)
    }

    fn supports_burst_ingress(&self) -> bool {
        true
    }

    fn open_tun_batched(
        &self,
        tag: &str,
        options: &TunOptions,
        bursts: Option<common::inbound::BurstTx>,
    ) -> Result<PacketChannel, CoreError> {
        check_supported(tag, options)?;
        let requested = options.interface_name.clone().unwrap_or_default();
        let (file, interface) = open_utun(&requested)?;
        if matches!(options.effective_stack(), "" | "go") {
            enable_receive_bursts(&file, options.effective_mtu())?;
        }
        let gateway = if options
            .route_exclude_address
            .iter()
            .any(|a| a.contains(':'))
        {
            default_gateway(true).or_else(|| default_gateway(false))
        } else {
            default_gateway(false)
        };
        let plan = darwin_tun_plan(&interface, options, gateway)?;
        super::darwin_io::start(file, plan, options.effective_mtu() as usize, tag, bursts)
    }
}

/// Bridge backend (protocol/bridge backend_darwin.go):
/// utun + pf NAT + forwarding, sysctls restored on close.
pub fn start_bridge(
    tag: &str,
    bound_interface: &str,
    bridge_name: &str,
    index: usize,
) -> Result<Arc<dyn FlowPort>, CoreError> {
    let (v4, v6) = bridge_port_addresses(index);
    let requested = if bridge_name.is_empty() {
        String::new()
    } else {
        bridge_name.to_string()
    };
    let (file, interface) =
        open_utun(&requested).map_err(|e| msg(format!("bridge outbound {tag}: {e}")))?;
    let egress = if bound_interface.is_empty() {
        default_interface_name()
    } else {
        bound_interface.to_string()
    };
    let restore: Vec<(String, String)> = ["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"]
        .iter()
        .filter_map(|key| sysctl_get(key).map(|value| (key.to_string(), value)))
        .collect();
    let plan = darwin_bridge_plan(&interface, &egress, v4, Some(v6));
    plan.apply(&format!("bridge outbound {tag}"))?;
    let read_file = file
        .try_clone()
        .map_err(|e| msg(format!("bridge outbound {tag}: dup utun fd: {e}")))?;
    let mut writer = file;
    let port = DeviceBridgePort::new(
        interface,
        v4,
        Some(v6),
        Box::new(move |packet| {
            if write_packet(&mut writer, packet) {
                Ok(())
            } else {
                Err(msg("bridge utun write failed".to_string()))
            }
        }),
        Box::new(move || {
            plan.teardown_best_effort();
            for (key, value) in restore {
                let _ = std::process::Command::new("sysctl")
                    .args(["-w", &format!("{key}={value}")])
                    .output();
            }
        }),
    );
    let weak = Arc::downgrade(&port);
    let mut reader = read_file;
    std::thread::spawn(move || {
        while let Some(packet) = read_packet(&mut reader) {
            match weak.upgrade() {
                Some(port) if !port.is_closed() => port.deliver_return(&packet),
                _ => break,
            }
        }
    });
    Ok(port as Arc<dyn FlowPort>)
}
