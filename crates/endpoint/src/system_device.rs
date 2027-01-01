//! System interface for VPN endpoints (EP2, Linux).
//!
//! Reference (official sing-box): `transport/device/system.go`
//! and per-protocol `device_system.go` (e.g.
//! `transport/wireguard/device_system.go`): `system: true`
//! builds a real TUN device through sing-tun with the
//! endpoint `name`, MTU, tunnel addresses and `gso`
//! (defaulted to the `system` value in `protocol/*`, so GSO
//! is on unless `gso: false`); without `system`, `gso` never
//! reaches a device and is a no-op. No auto-route is
//! installed for endpoints: address assignment creates the
//! connected route, further routing is the host's.
//!
//! Here the TUN device bridges to the generic endpoint stack
//! (system+stack shape): packets the kernel routes into the
//! interface are encapsulated directly, decapsulated packets
//! addressed to the host tunnel address are written back to
//! the TUN for kernel delivery (see `stack::classify_inner`
//! for the split against userspace-stack flows), and
//! endpoint dial/listen keep running over the inner stack
//! with `tcp_congestion_control` (reno/cubic/bbr) applied
//! there. GSO uses IFF_VNET_HDR + TUNSETOFFLOAD: kernel
//! aggregates are split before encapsulation
//! (`net::packet_io::gso_split`), decapsulated batches
//! are GRO-coalesced on write (`gro_coalesce`).
//!
//! Non-Linux platforms have no system device here and error
//! explicitly at start (never silently userspace).

use common::{msg, CoreError};
use net::packet_io::{gro_coalesce, gso_split, VirtioNetHdr, VIRTIO_NET_HDR_LEN};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Resolved `system`/`name`/`gso` device options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemDeviceOptions {
    pub name: String,
    pub gso: bool,
    /// Require a new device and a confirmed MTU for managed interfaces.
    pub exclusive: bool,
}

impl SystemDeviceOptions {
    /// `gso` defaults to the `system` value upstream
    /// (protocol/* device options), i.e. on for a system
    /// device unless explicitly disabled.
    pub fn resolve(name: &str, gso: Option<bool>) -> Self {
        Self {
            name: name.to_string(),
            gso: gso.unwrap_or(true),
            exclusive: false,
        }
    }

    /// Interface name handed to TUNSETIFF; empty selects a
    /// kernel-assigned `tunN` (official: automatically
    /// selected if empty).
    pub fn interface_name(&self) -> Result<String, CoreError> {
        validate_interface_name(&self.name)?;
        Ok(if self.name.is_empty() {
            "tun%d".to_string()
        } else {
            self.name.clone()
        })
    }
}

pub fn validate_interface_name(name: &str) -> Result<(), CoreError> {
    if name.len() >= 16 || name.contains(['/', '\0']) || matches!(name, "." | "..") {
        return Err(msg(format!(
            "system interface: invalid interface name {name:?}"
        )));
    }
    Ok(())
}

/// Split one TUN read frame into inner IP packets: with GSO
/// the frame carries a virtio-net header and may be a
/// TCP/UDP aggregate that must be segmented before
/// encapsulation (each segment then fits the tunnel MTU).
pub fn split_frame(frame: &[u8], gso: bool) -> Vec<Vec<u8>> {
    if !gso {
        return if frame.is_empty() {
            Vec::new()
        } else {
            vec![frame.to_vec()]
        };
    }
    if frame.len() <= VIRTIO_NET_HDR_LEN {
        return Vec::new();
    }
    let Some(hdr) = VirtioNetHdr::decode(&frame[..VIRTIO_NET_HDR_LEN]) else {
        return Vec::new();
    };
    gso_split(&frame[VIRTIO_NET_HDR_LEN..], &hdr)
}

/// Build the TUN write frames for a batch of decapsulated
/// packets: GRO-coalesced aggregates when kernel offload is
/// on, zero-virtio-header frames when only IFF_VNET_HDR is
/// on (offload unsupported), plain packets otherwise.
pub fn write_frames(packets: Vec<Vec<u8>>, vnet_hdr: bool, gro: bool) -> Vec<Vec<u8>> {
    if !vnet_hdr {
        return packets;
    }
    if !gro {
        return packets
            .into_iter()
            .map(|packet| {
                let mut frame = vec![0u8; VIRTIO_NET_HDR_LEN];
                frame.extend_from_slice(&packet);
                frame
            })
            .collect();
    }
    gro_coalesce(packets)
        .into_iter()
        .map(|gro| {
            let mut frame = vec![0u8; VIRTIO_NET_HDR_LEN];
            if let Some(hdr) = gro.hdr {
                hdr.encode(
                    (&mut frame[..VIRTIO_NET_HDR_LEN])
                        .try_into()
                        .expect("virtio header slice"),
                );
            }
            frame.extend_from_slice(&gro.packet);
            frame
        })
        .collect()
}

/// Live system TUN device: writer channel for decapsulated
/// host-bound packets; the reader pump forwards kernel
/// packets to `packet_out` (encapsulation) until `alive`
/// clears or the encapsulation side closes, then drops the
/// fd so the (non-persistent) interface disappears.
pub struct SystemDevice {
    pub name: String,
    pub gso: bool,
    pub write_tx: mpsc::Sender<Vec<u8>>,
    alive: Arc<AtomicBool>,
}

impl Drop for SystemDevice {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
    }
}

/// Open and configure the system TUN interface (Linux):
/// TUNSETIFF (+IFF_VNET_HDR/TUNSETOFFLOAD for GSO), MTU,
/// tunnel addresses, link up; spawn reader/writer pumps.
/// `packet_out` receives kernel packets to encapsulate;
/// `suspended`/`on_packet` mirror the on-demand device
/// Down/WakeForPacket behavior of the inner stack.
#[allow(clippy::too_many_arguments)]
pub fn start_system_device(
    options: &SystemDeviceOptions,
    addresses: &[(IpAddr, u8)],
    mtu: usize,
    packet_out: mpsc::Sender<Vec<u8>>,
    suspended: Arc<AtomicBool>,
    on_packet: Arc<dyn Fn() + Send + Sync>,
) -> Result<SystemDevice, CoreError> {
    #[cfg(target_os = "linux")]
    {
        linux::start(options, addresses, mtu, packet_out, suspended, on_packet)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (addresses, mtu, packet_out, suspended, on_packet);
        options.interface_name()?;
        Err(msg(
            "system interface is only supported on Linux in this build",
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    fn ip(args: &[&str]) -> Result<(), CoreError> {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .map_err(|e| msg(format!("system interface: run ip {}: {e}", args.join(" "))))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(msg(format!(
                "system interface: ip {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    /// TUNSETOFFLOAD (sing-tun tun_linux_flags.go): TCP+UDP
    /// offloads, falling back to TCP only; failure keeps the
    /// vnet header without kernel aggregates.
    fn set_offload(fd: std::os::fd::RawFd) -> bool {
        const TCP_OFFLOADS: libc::c_int = 0x01 | 0x02 | 0x04; // CSUM|TSO4|TSO6
        const UDP_OFFLOADS: libc::c_int = 0x20 | 0x40; // USO4|USO6
        for flags in [TCP_OFFLOADS | UDP_OFFLOADS, TCP_OFFLOADS] {
            // SAFETY: TUNSETOFFLOAD takes an int by value.
            if unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, flags) } == 0 {
                return true;
            }
        }
        false
    }

    pub fn start(
        options: &SystemDeviceOptions,
        addresses: &[(IpAddr, u8)],
        mtu: usize,
        packet_out: mpsc::Sender<Vec<u8>>,
        suspended: Arc<AtomicBool>,
        on_packet: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<SystemDevice, CoreError> {
        let requested = options.interface_name()?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| {
                msg(format!(
                    "system interface: open /dev/net/tun: {e} (root/CAP_NET_ADMIN required)"
                ))
            })?;
        let mut ifr = [0u8; 40];
        ifr[..requested.len()].copy_from_slice(requested.as_bytes());
        let mut flags: i16 = 0x0001 | 0x1000; // IFF_TUN | IFF_NO_PI
        if options.exclusive {
            flags |= i16::MIN; // IFF_TUN_EXCL: never adopt a pre-existing interface.
        }
        if options.gso {
            flags |= 0x4000; // IFF_VNET_HDR
        }
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: ifr is a valid ifreq buffer for the owned fd.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, ifr.as_mut_ptr()) };
        if rc != 0 {
            return Err(msg(format!(
                "system interface: TUNSETIFF {requested}: {} (root/CAP_NET_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        let name_end = ifr.iter().position(|b| *b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&ifr[..name_end]).into_owned();
        // Without kernel offload support, GRO aggregates on
        // write would be rejected; keep the vnet header with
        // plain (zero-header) frames instead.
        let offload = options.gso && set_offload(file.as_raw_fd());
        // Configure like sing-tun: MTU (best effort, EPERM
        // tolerated upstream), addresses (replace, so a
        // persistent device reuses cleanly), link up.
        let mtu_result = ip(&["link", "set", "dev", &name, "mtu", &mtu.to_string()]);
        if options.exclusive {
            mtu_result?;
        }
        for (addr, bits) in addresses {
            let prefix = format!("{addr}/{bits}");
            ip(&[
                if addr.is_ipv6() { "-6" } else { "-4" },
                "addr",
                "replace",
                &prefix,
                "dev",
                &name,
            ])?;
        }
        ip(&["link", "set", "dev", &name, "up"])?;

        let alive = Arc::new(AtomicBool::new(true));
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(1024);
        // Writer pump: decapsulated host-bound packets,
        // batched for GRO when GSO is on. Per-packet write
        // errors (EMSGSIZE, ENOBUFS) drop the packet, as
        // upstream; the pump ends when the stack goes away.
        {
            let mut writer = file
                .try_clone()
                .map_err(|e| msg(format!("system interface {name}: clone tun fd: {e}")))?;
            let gso = offload;
            let options_gso = options.gso;
            std::thread::spawn(move || {
                while let Some(first) = write_rx.blocking_recv() {
                    let mut batch = vec![first];
                    while batch.len() < 32 {
                        match write_rx.try_recv() {
                            Ok(packet) => batch.push(packet),
                            Err(_) => break,
                        }
                    }
                    for frame in write_frames(batch, options_gso, gso) {
                        let _ = writer.write_all(&frame);
                    }
                }
            });
        }
        // Reader pump: kernel packets to encapsulate. Poll
        // with a timeout so clearing `alive` (stack drop)
        // tears the interface down instead of leaking it.
        {
            let mut reader = file;
            let alive = alive.clone();
            let gso = options.gso;
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536 + VIRTIO_NET_HDR_LEN];
                while alive.load(Ordering::SeqCst) {
                    let mut pfd = libc::pollfd {
                        fd: reader.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: pfd is a valid pollfd for the owned fd.
                    let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
                    if rc <= 0 || pfd.revents & libc::POLLIN == 0 {
                        if pfd.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                            break;
                        }
                        continue;
                    }
                    let n = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    on_packet();
                    if suspended.load(Ordering::SeqCst) {
                        continue;
                    }
                    for packet in split_frame(&buf[..n], gso) {
                        if packet_out.blocking_send(packet).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        Ok(SystemDevice {
            name,
            gso: options.gso,
            write_tx,
            alive,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gso_defaults_to_system_and_name_validation() {
        // EP1: gso defaulted to `system` upstream.
        assert!(SystemDeviceOptions::resolve("wg0", None).gso);
        assert!(SystemDeviceOptions::resolve("wg0", Some(true)).gso);
        assert!(!SystemDeviceOptions::resolve("wg0", Some(false)).gso);
        assert_eq!(
            SystemDeviceOptions::resolve("", None)
                .interface_name()
                .unwrap(),
            "tun%d"
        );
        assert_eq!(
            SystemDeviceOptions::resolve("wg0", None)
                .interface_name()
                .unwrap(),
            "wg0"
        );
        for bad in ["0123456789abcdef", "a/b", "..", "."] {
            assert!(
                SystemDeviceOptions::resolve(bad, None)
                    .interface_name()
                    .is_err(),
                "{bad}"
            );
        }
    }

    fn udp_packet(payload: &[u8]) -> Vec<u8> {
        common::build_udp_packet(
            "10.0.0.1".parse().unwrap(),
            1234,
            "10.0.0.2".parse().unwrap(),
            53,
            payload,
        )
    }

    #[test]
    fn frame_split_and_write_round_trip() {
        let packet = udp_packet(b"hello");
        // No GSO: frame is the packet itself.
        assert_eq!(split_frame(&packet, false), vec![packet.clone()]);
        assert_eq!(
            write_frames(vec![packet.clone()], false, false),
            vec![packet.clone()]
        );
        // GSO write adds a zero virtio header for a single
        // packet; splitting it returns the packet.
        let frames = write_frames(vec![packet.clone()], true, true);
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][..VIRTIO_NET_HDR_LEN], &[0u8; VIRTIO_NET_HDR_LEN]);
        assert_eq!(split_frame(&frames[0], true), vec![packet.clone()]);
        // Vnet header without kernel offload: zero header,
        // no coalescing, still split-round-trips.
        let frames = write_frames(vec![packet.clone()], true, false);
        assert_eq!(split_frame(&frames[0], true), vec![packet]);
        // Truncated vnet frames drop instead of panicking.
        assert!(split_frame(&[0u8; 5], true).is_empty());
        assert!(split_frame(&[], false).is_empty());
    }

    #[test]
    fn gso_aggregate_splits_into_mtu_segments() {
        // Two same-tuple UDP datagrams GRO-coalesce into one
        // aggregate frame; splitting restores both payloads.
        let a = udp_packet(&[b'a'; 100]);
        let b = udp_packet(&[b'b'; 100]);
        let frames = write_frames(vec![a, b], true, true);
        assert_eq!(frames.len(), 1);
        let hdr = VirtioNetHdr::decode(&frames[0][..VIRTIO_NET_HDR_LEN]).unwrap();
        assert_ne!(hdr.gso_type, net::packet_io::VIRTIO_NET_HDR_GSO_NONE);
        let segments = split_frame(&frames[0], true);
        assert_eq!(segments.len(), 2);
        assert!(segments[0].ends_with(&[b'a'; 100]));
        assert!(segments[1].ends_with(&[b'b'; 100]));
    }
}
