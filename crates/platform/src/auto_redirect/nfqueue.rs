// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Judge concurrency bounds: flows being judged at once
/// (one judge thread each) and packets held per flow.
/// Official sing-tun sets QUEUE_MAXLEN 4096 without the
/// queue-bypass flag, so a full kernel queue drops packets;
/// the same drop (counted) applies here instead of
/// fail-open accept, which would leak traffic past routing.
pub(crate) const NFQUEUE_JUDGE_MAX_FLOWS: usize = 256;
pub(crate) const NFQUEUE_PER_FLOW_MAX_QUEUED: usize = 64;

static NFQUEUE_BOUND_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn nfqueue_bound_drops() -> u64 {
    NFQUEUE_BOUND_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Admit a packet into judging: existing flow under its
/// per-flow queue cap, or a new flow under the judge cap.
pub(crate) fn judge_admission(judging_flows: usize, queued_for_flow: Option<usize>) -> bool {
    match queued_for_flow {
        Some(queued) => queued < NFQUEUE_PER_FLOW_MAX_QUEUED,
        None => judging_flows < NFQUEUE_JUDGE_MAX_FLOWS,
    }
}

pub(crate) const NF_DROP: u32 = 0;
pub(crate) const NF_ACCEPT: u32 = 1;
pub(crate) const NF_REPEAT: u32 = 4;

pub(crate) fn nl_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

pub(crate) fn nl_message(msg_type: u16, queue: u16, seq: u32, attrs: &[u8]) -> Vec<u8> {
    // nlmsghdr + nfgenmsg (family AF_UNSPEC, version 0,
    // res_id = queue number big-endian).
    let len = 16 + 4 + attrs.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&msg_type.to_ne_bytes());
    out.extend_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.push(0); // AF_UNSPEC
    out.push(0); // NFNETLINK_V0
    out.extend_from_slice(&queue.to_be_bytes());
    out.extend_from_slice(attrs);
    out
}

pub(crate) fn nfqueue_config(queue: u16, seq: u32, command: u8, pf: u16) -> Vec<u8> {
    let mut attrs = Vec::new();
    let mut cmd = vec![command, 0];
    cmd.extend_from_slice(&pf.to_be_bytes());
    nl_attr(&mut attrs, 1, &cmd); // NFQA_CFG_CMD
    nl_message((3 << 8) | 2, queue, seq, &attrs) // NFQNL_MSG_CONFIG
}

pub(crate) struct NfqueueSocket {
    pub(crate) fd: i32,
    pub(crate) seq: u32,
}

impl NfqueueSocket {
    pub(crate) fn open(queue: u16) -> Result<Self, CoreError> {
        // SAFETY: plain socket creation; fd owned by self.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                12, // NETLINK_NETFILTER
            )
        };
        if fd < 0 {
            return Err(msg(format!(
                "auto_redirect nfqueue: socket: {} (CAP_NET_ADMIN required)",
                std::io::Error::last_os_error()
            )));
        }
        let mut socket = NfqueueSocket { fd, seq: 1 };
        let setup = (|| -> Result<(), CoreError> {
            // PF_BIND both families, BIND queue, copy packet
            // 0xffff, maxlen 4096, GSO flag (nfqueueHandler.Start).
            for pf in [libc::AF_INET as u16, libc::AF_INET6 as u16] {
                {
                    let seq = socket.next_seq();
                    socket.send(&nfqueue_config(queue, seq, 3, pf))?;
                }
            }
            {
                let seq = socket.next_seq();
                socket.send(&nfqueue_config(queue, seq, 1, 0))?;
            }
            let mut attrs = Vec::new();
            let mut params = Vec::new();
            params.extend_from_slice(&0xffffu32.to_be_bytes());
            params.push(2); // NFQNL_COPY_PACKET
            nl_attr(&mut attrs, 2, &params); // NFQA_CFG_PARAMS
            nl_attr(&mut attrs, 3, &4096u32.to_be_bytes()); // QUEUE_MAXLEN
            nl_attr(&mut attrs, 4, &4u32.to_be_bytes()); // CFG_MASK = GSO
            nl_attr(&mut attrs, 5, &4u32.to_be_bytes()); // CFG_FLAGS = GSO
            let message = nl_message((3 << 8) | 2, queue, socket.next_seq(), &attrs);
            socket.send(&message)?;
            // Drain setup acks/errors briefly; an NLMSG_ERROR
            // with a negative errno fails the bind.
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
            let mut buf = vec![0u8; 4096];
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: socket.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd valid for owned fd.
                let rc = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis().min(50) as i32) };
                if rc <= 0 {
                    continue;
                }
                // SAFETY: buf is writable for its length.
                let n = unsafe {
                    libc::recv(
                        socket.fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n < 20 {
                    continue;
                }
                let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
                if msg_type == 2 {
                    // NLMSG_ERROR: i32 errno at offset 16.
                    let errno = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
                    if errno < 0 {
                        return Err(msg(format!(
                            "auto_redirect nfqueue {queue}: bind failed: {} (CAP_NET_ADMIN / nft_queue required)",
                            std::io::Error::from_raw_os_error(-errno)
                        )));
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = setup {
            // SAFETY: fd owned, closed once here.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        Ok(socket)
    }

    pub(crate) fn next_seq(&mut self) -> u32 {
        let seq = self.seq;
        self.seq += 1;
        seq
    }

    pub(crate) fn send(&self, message: &[u8]) -> Result<(), CoreError> {
        // SAFETY: message buffer live for the call.
        let rc = unsafe {
            libc::send(
                self.fd,
                message.as_ptr() as *const libc::c_void,
                message.len(),
                0,
            )
        };
        if rc < 0 {
            return Err(msg(format!(
                "auto_redirect nfqueue: send: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    pub(crate) fn verdict(&mut self, queue: u16, id: u32, verdict: u32, mark: Option<u32>) {
        let mut attrs = Vec::new();
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&verdict.to_be_bytes());
        hdr.extend_from_slice(&id.to_be_bytes());
        nl_attr(&mut attrs, 2, &hdr); // NFQA_VERDICT_HDR
        if let Some(mark) = mark {
            nl_attr(&mut attrs, 3, &mark.to_be_bytes()); // NFQA_MARK
        }
        let message = nl_message((3 << 8) | 1, queue, self.next_seq(), &attrs);
        let _ = self.send(&message);
    }
}

impl Drop for NfqueueSocket {
    fn drop(&mut self) {
        // SAFETY: fd owned; closing unbinds the queue so a
        // leftover queue rule bypasses instead of dropping
        // (nfqueueHandler.Close).
        unsafe { libc::close(self.fd) };
    }
}

pub(crate) type FlowKey = (u8, SocketAddr, SocketAddr);

pub struct NfqueueHandler {
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) thread: Option<std::thread::JoinHandle<()>>,
    pub filter: Arc<RwLock<AddressFilter>>,
}

impl NfqueueHandler {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        queue: u16,
        marks: (u32, u32, u32),
        judge: AutoRedirectJudge,
        tag: String,
        repeat_on_accept: bool,
        dns_rewrite: Option<(Option<IpAddr>, Option<IpAddr>)>,
        addresses: &RouteAddresses,
        tun_prefixes: Vec<(IpAddr, u8)>,
    ) -> Result<Self, CoreError> {
        let socket = NfqueueSocket::open(queue)?;
        let stop = Arc::new(AtomicBool::new(false));
        let filter = Arc::new(RwLock::new(AddressFilter::build(addresses)));
        let thread = {
            let stop = stop.clone();
            let filter = filter.clone();
            std::thread::spawn(move || {
                nfqueue_loop(
                    socket,
                    queue,
                    marks,
                    judge,
                    tag,
                    repeat_on_accept,
                    dns_rewrite,
                    filter,
                    tun_prefixes,
                    stop,
                )
            })
        };
        Ok(NfqueueHandler {
            stop,
            thread: Some(thread),
            filter,
        })
    }

    pub(crate) fn close(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for NfqueueHandler {
    fn drop(&mut self) {
        self.close();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn nfqueue_loop(
    mut socket: NfqueueSocket,
    queue: u16,
    marks: (u32, u32, u32),
    judge: AutoRedirectJudge,
    tag: String,
    repeat_on_accept: bool,
    dns_rewrite: Option<(Option<IpAddr>, Option<IpAddr>)>,
    filter: Arc<RwLock<AddressFilter>>,
    tun_prefixes: Vec<(IpAddr, u8)>,
    stop: Arc<AtomicBool>,
) {
    let (input_mark, output_mark, reset_mark) = marks;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => Arc::new(runtime),
        Err(_) => return,
    };
    // Bounded verdict channel: at most one verdict per
    // judging flow, so the judge cap bounds it too; a full
    // channel backpressures the judge thread, never grows.
    let (verdict_tx, verdict_rx) =
        std::sync::mpsc::sync_channel::<(FlowKey, ParsedPacket, Option<FlowAction>)>(
            NFQUEUE_JUDGE_MAX_FLOWS,
        );
    let mut judging: HashMap<FlowKey, Vec<(u32, u32)>> = HashMap::new();
    let mut buf = vec![0u8; 65536 + 4096];
    while !stop.load(Ordering::Relaxed) {
        // Completed judgements first.
        while let Ok((key, packet, action)) = verdict_rx.try_recv() {
            let Some(queued) = judging.remove(&key) else {
                continue;
            };
            let (verdict, mark) = verdict_for(
                action.as_ref(),
                &packet,
                repeat_on_accept,
                input_mark,
                output_mark,
                reset_mark,
            );
            for (id, previous) in queued {
                // Coalesced packets may carry different unrelated mark bits.
                let mark = mark.map(|value| {
                    if value == output_mark {
                        MarkMasks::new(marks).merge_output(previous, value)
                    } else {
                        value
                    }
                });
                socket.verdict(queue, id, verdict, mark);
            }
        }
        let mut pfd = libc::pollfd {
            fd: socket.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd valid for owned fd.
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc <= 0 {
            continue;
        }
        // SAFETY: buf writable for its length.
        let n = unsafe {
            libc::recv(
                socket.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 20 {
            continue;
        }
        let data = &buf[..n as usize];
        let mut offset = 0usize;
        while offset + 16 <= data.len() {
            let len = u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
            if len < 20 || offset + len > data.len() {
                break;
            }
            let message = &data[offset..offset + len];
            offset += (len + 3) & !3;
            let msg_type = u16::from_ne_bytes([message[4], message[5]]);
            if msg_type != (3 << 8) {
                continue; // not NFQNL_MSG_PACKET
            }
            // attrs after nlmsghdr(16) + nfgenmsg(4)
            let mut id = None;
            let mut mark = 0u32;
            let mut payload: &[u8] = &[];
            let mut attr_offset = 20usize;
            while attr_offset + 4 <= message.len() {
                let attr_len =
                    u16::from_ne_bytes(message[attr_offset..attr_offset + 2].try_into().unwrap())
                        as usize;
                let attr_type = u16::from_ne_bytes(
                    message[attr_offset + 2..attr_offset + 4]
                        .try_into()
                        .unwrap(),
                );
                if attr_len < 4 || attr_offset + attr_len > message.len() {
                    break;
                }
                let value = &message[attr_offset + 4..attr_offset + attr_len];
                match attr_type {
                    1 if value.len() >= 4 => {
                        id = Some(u32::from_be_bytes(value[..4].try_into().unwrap()));
                    }
                    3 if value.len() >= 4 => {
                        mark = u32::from_be_bytes(value[..4].try_into().unwrap());
                    }
                    10 => payload = value,
                    _ => {}
                }
                attr_offset += (attr_len + 3) & !3;
            }
            let Some(id) = id else { continue };
            let Some(packet) = parse_packet(payload) else {
                socket.verdict(queue, id, NF_ACCEPT, None);
                continue;
            };
            // iptables address filter (route_*_set has no
            // ipset): filtered destinations bypass.
            if repeat_on_accept && !filter.read().unwrap().allow(packet.destination.ip()) {
                socket.verdict(
                    queue,
                    id,
                    NF_REPEAT,
                    Some(MarkMasks::new(marks).merge_output(mark, output_mark)),
                );
                continue;
            }
            let key: FlowKey = (packet.protocol, packet.source, packet.destination);
            if !judge_admission(judging.len(), judging.get(&key).map(|queued| queued.len())) {
                NFQUEUE_BOUND_DROPS.fetch_add(1, Ordering::Relaxed);
                socket.verdict(queue, id, NF_DROP, None);
                continue;
            }
            if let Some(queued) = judging.get_mut(&key) {
                queued.push((id, mark));
                continue;
            }
            judging.insert(key, vec![(id, mark)]);
            // Judge destination: iptables DNS hijack rewrites
            // to the tun DNS server (dnsHijackDestination).
            let mut judge_destination = packet.destination;
            let mut dns_hijack_address = false;
            if let Some((dns4, dns6)) = dns_rewrite {
                if packet.destination.port() == 53
                    && matches!(packet.protocol, 6 | 17)
                    && dns_hijack_source(packet.source.ip(), &tun_prefixes)
                {
                    let server = if packet.source.is_ipv4() { dns4 } else { dns6 };
                    if let Some(server) = server {
                        judge_destination = SocketAddr::new(server, 53);
                        dns_hijack_address = true;
                    }
                }
            }
            let request = FlowJudgeRequest {
                inbound: tag.clone(),
                network: match packet.protocol {
                    6 => "tcp".to_string(),
                    17 => "udp".to_string(),
                    _ => "icmp".to_string(),
                },
                source: packet.source,
                destination: judge_destination,
                dns_hijack_address,
                local_address: false,
                first_payload: packet.first_payload.clone(),
            };
            let judge = judge.clone();
            let verdict_tx = verdict_tx.clone();
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                let action = runtime
                    .block_on(judge(request))
                    .map(|verdict| {
                        // Bypass with a flow port (bridge /
                        // endpoint) forwards through the stack
                        // dispatcher; only bypass without an
                        // outbound is the kernel verdict.
                        if verdict.action == FlowAction::Bypass && verdict.port.is_some() {
                            FlowAction::Flow
                        } else {
                            verdict.action
                        }
                    })
                    .ok();
                let _ = verdict_tx.send((key, packet, action));
            });
        }
    }
    // Closing: accept anything still queued so shutdown does
    // not blackhole flows (queue rules are removed first by
    // the caller; bypass flag covers the rest).
    for (_, queued) in judging {
        for (id, _) in queued {
            socket.verdict(queue, id, NF_ACCEPT, None);
        }
    }
}

pub(crate) fn dns_hijack_source(source: IpAddr, tun_prefixes: &[(IpAddr, u8)]) -> bool {
    let local = match source {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_private(),
        IpAddr::V6(a) => {
            a.is_loopback()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || (a.segments()[0] & 0xfe00) == 0xfc00
        }
    };
    local
        || tun_prefixes.iter().any(|(addr, bits)| {
            addr.is_ipv6() == source.is_ipv6() && prefix_contains(*addr, *bits, source)
        })
}

/// `applyVerdict` + `acceptVerdict` (nfqueue_linux.go).
pub(crate) fn verdict_for(
    action: Option<&FlowAction>,
    packet: &ParsedPacket,
    repeat_on_accept: bool,
    input_mark: u32,
    output_mark: u32,
    reset_mark: u32,
) -> (u32, Option<u32>) {
    // nftables mode: ACCEPT with the mark instead of
    // NF_REPEAT for flow/bypass. The output prematch chain
    // is a route hook; REPEAT re-enters it after the mark
    // change reroutes the packet into the tun, delivering
    // the first packet twice (VM: ping seq=1 DUP, later
    // ct-marked packets single). ACCEPT continues through
    // the NAT/mark chains, whose exclude rules set the ct
    // mark from the packet mark, and the mark chain
    // reroutes once. iptables mode keeps REPEAT (its
    // chains need the re-entry to apply marks).
    let marked = |mark: u32| {
        if repeat_on_accept {
            (NF_REPEAT, Some(mark))
        } else {
            (NF_ACCEPT, Some(mark))
        }
    };
    match action {
        Some(FlowAction::Bypass) => marked(output_mark),
        Some(FlowAction::Reject {
            method: common::RejectMethod::Drop,
            ..
        }) => (NF_DROP, None),
        Some(FlowAction::Reject { .. }) => {
            if packet.protocol == 6 {
                (NF_REPEAT, Some(reset_mark))
            } else {
                marked(input_mark)
            }
        }
        Some(FlowAction::Drop) => (NF_DROP, None),
        Some(FlowAction::Flow) | Some(FlowAction::HijackDns) => marked(input_mark),
        // Accept (and judge failure, fail-open into the
        // stack/redirect path).
        _ => {
            if !repeat_on_accept || (packet.protocol == 6 && packet.destination.is_ipv4()) {
                (NF_ACCEPT, None)
            } else {
                (NF_REPEAT, Some(input_mark))
            }
        }
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    #[test]
    fn judge_admission_caps_flows_and_per_flow_queue() {
        assert!(judge_admission(0, None));
        assert!(judge_admission(NFQUEUE_JUDGE_MAX_FLOWS - 1, None));
        assert!(!judge_admission(NFQUEUE_JUDGE_MAX_FLOWS, None));
        assert!(judge_admission(
            NFQUEUE_JUDGE_MAX_FLOWS,
            Some(NFQUEUE_PER_FLOW_MAX_QUEUED - 1)
        ));
        assert!(!judge_admission(0, Some(NFQUEUE_PER_FLOW_MAX_QUEUED)));
    }
}
