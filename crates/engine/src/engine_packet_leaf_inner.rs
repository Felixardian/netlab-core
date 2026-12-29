// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    pub(crate) async fn listen_packet_leaf_inner(
        self: &Arc<Self>,
        tag: &str,
        dst: &UdpAddr,
        inbound: &str,
        depth: usize,
    ) -> Result<PacketConn, CoreError> {
        if depth > adapter::OUTBOUND_CHAIN_MAX_DEPTH {
            return Err(msg("detour chain too deep (cycle?)"));
        }
        // Multiplex UDP (common/mux client ListenPacket):
        // UDP-over-mux stream through the same outbound.
        let multiplex = match self.kind_clone(tag) {
            Some(OutboundKind::Shadowsocks { multiplex, .. })
            | Some(OutboundKind::Vless { multiplex, .. })
            | Some(OutboundKind::Vmess { multiplex, .. })
            | Some(OutboundKind::Trojan { multiplex, .. }) => multiplex,
            _ => None,
        };
        if let Some(multiplex) = multiplex.filter(|m| m.enabled) {
            let client = {
                let mut clients = self.proto_cache.mux_clients.lock().unwrap();
                clients
                    .entry(tag.to_string())
                    .or_insert_with(|| Arc::new(transport::mux::MuxClient::new(multiplex.clone())))
                    .clone()
            };
            let engine = self.clone();
            let tag_owned = tag.to_string();
            let inbound_owned = inbound.to_string();
            return Box::pin(client.listen_packet(dst, move || {
                let engine = engine.clone();
                let tag_owned = tag_owned.clone();
                let inbound = inbound_owned.clone();
                async move {
                    let mut mux_target = Target {
                        host: transport::mux::MUX_DESTINATION_HOST.to_string(),
                        port: transport::mux::MUX_DESTINATION_PORT,
                        network: "tcp".into(),
                        inbound,
                        meta: Default::default(),
                    };
                    mux_target.meta.protocol = Some("mux-session".to_string());
                    Box::pin(engine.dial_leaf(&tag_owned, &mux_target, depth + 1)).await
                }
            }))
            .await;
        }
        // udp_over_tcp (sing common/uot Client): socks/shadowsocks
        // UDP rides a TCP stream dialed to the magic destination
        // through the same outbound.
        let uot_version = match self.kind_clone(tag) {
            Some(OutboundKind::Socks {
                udp_over_tcp_enabled: true,
                udp_over_tcp_version,
                ..
            })
            | Some(OutboundKind::Shadowsocks {
                udp_over_tcp_enabled: true,
                udp_over_tcp_version,
                ..
            }) => Some(udp_over_tcp_version),
            _ => None,
        };
        if let Some(version) = uot_version {
            let magic = proto_udp::uot_magic_target(version, inbound);
            let stream = Box::pin(self.dial_leaf(tag, &magic, depth + 1)).await?;
            return Ok(proto_udp::uot_packet_conn(stream, dst));
        }
        let ctx: Arc<dyn DialContext> = self.clone();
        if !matches!(
            self.kind_clone(tag),
            Some(
                OutboundKind::Selector { .. }
                    | OutboundKind::UrlTest { .. }
                    | OutboundKind::LoadBalance { .. }
            )
        ) {
            self.check_network(tag, "udp")?;
        }
        if self.is_endpoint(tag) {
            self.check_network(tag, "udp")?;
            return self.listen_packet_endpoint(tag).await;
        }
        match self.dial_outbound_kind(tag)? {
            Some(OutboundKind::Direct {
                detour,
                domain_resolver,
                ..
            }) => {
                if let Some(detour) = detour {
                    let leaf = self.resolve_group_network(&detour, 0, "udp")?;
                    return Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await;
                }
                // protocol/direct/outbound.go ListenPacket: bind an
                // unconnected UDP socket (endpoint-independent
                // replies from any peer reach the NAT filter).
                let resolver = domain_resolver.as_ref().or(self
                    .options
                    .route
                    .default_domain_resolver
                    .as_ref());
                // 141: route resolve result wins over
                // re-resolving (TCP direct parity).
                let routed_ips = net::current_route_destination_ips();
                let ips = if !routed_ips.is_empty() {
                    routed_ips.clone()
                } else {
                    self.resolve_domain(
                        &dst.host,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        inbound,
                        false,
                    )
                    .await?
                };
                let v6 = ips.first().is_some_and(|ip| ip.is_ipv6());
                let local: std::net::SocketAddr = if v6 {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let socket = net::bind_udp(local).await?;
                // Route-options udp_connect (route/conn.go):
                // DialContext connects the socket to the
                // destination instead of ListenPacket.
                let connected = if net::current_udp_connect() {
                    let ip = ips
                        .first()
                        .copied()
                        .ok_or_else(|| msg(format!("direct udp: no address for {}", dst.host)))?;
                    let peer = std::net::SocketAddr::new(ip, dst.port);
                    socket.connect(peer).await?;
                    Some(peer)
                } else {
                    None
                };
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Direct(
                    Box::new(proto_udp::DirectPacket {
                        socket: Arc::new(socket),
                        engine: self.clone(),
                        inbound: inbound.to_string(),
                        resolver: domain_resolver,
                        connected,
                        resolved_host: dst.host.clone(),
                        destination_ips: routed_ips,
                        disable_gso: net::udp_gso_disabled(net::current_dialer_options().udp_gso),
                        recv_state: tokio::sync::Mutex::new(net::UdpRecvBatch::new()),
                    }),
                )))
            }
            Some(OutboundKind::Block) => Err(msg("blocked by block outbound")),
            Some(OutboundKind::Pass) => Err(msg("pass outbound cannot dial")),
            Some(OutboundKind::Socks {
                server,
                server_port,
                version,
                username,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                if version != "5" {
                    return Err(msg(format!(
                        "socks outbound version {version}: UDP unsupported (SOCKS5/UoT only)"
                    )));
                }
                // sing protocol/socks/client.go DialContext(udp):
                // TCP control + UDP ASSOCIATE for the destination,
                // then datagrams to the reply bind address
                // (unspecified bind falls back to the server).
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let mut control = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let bind = proto::outbound::socks::socks5_client_handshake_cmd(
                    &mut control,
                    username.as_deref(),
                    password.as_deref(),
                    &dst.host,
                    dst.port,
                    0x03,
                )
                .await?;
                let relay = if bind.host == "0.0.0.0" || bind.host == "::" {
                    UdpAddr::new(server.clone(), bind.port)
                } else {
                    bind
                };
                let transport = self
                    .datagram_transport(
                        &relay.host,
                        relay.port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Socks {
                    transport,
                    _control: tokio::sync::Mutex::new(control),
                }))
            }
            Some(OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password,
                detour,
                domain_resolver,
                ..
            }) => {
                let codec = proto_udp::SsUdpCodec::new(&method, &password)?;
                let transport = self
                    .datagram_transport(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        inbound,
                        depth,
                    )
                    .await?;
                Ok(proto_udp::packet_conn(
                    proto_udp::PacketConnKind::Shadowsocks { transport, codec },
                ))
            }
            Some(OutboundKind::Vless {
                server,
                server_port,
                uuid,
                flow,
                encryption,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let mut stream = match self.vless_encryption_client(tag, encryption.as_deref())? {
                    Some(client) => client.handshake(stream).await?,
                    None => stream,
                };
                // protocol/vless/outbound.go: absent = xudp.
                match packet_encoding.as_deref() {
                    None | Some("xudp") => {
                        // DialEarlyXUDPPacketConn: request with
                        // CommandMux (no destination), then XUDP
                        // frames carry destinations. With vision
                        // flow the request carries flow addons and
                        // prepareConn wraps the stream in the
                        // vision padding data plane (sing-vmess
                        // vless/client.go). The response header
                        // precedes the frames in cleartext and
                        // must be consumed with or without vision
                        // (vless/protocol.go ReadResponse, as on
                        // the TCP path); feeding it to the XUDP
                        // frame parser reads length 0 and kills
                        // the session before the first reply.
                        let mut header = vec![0u8];
                        header.extend_from_slice(&protocol::parse_uuid_pub(&uuid));
                        if let Some(flow) = &flow {
                            let mut addons = vec![(1 << 3) | 2, flow.len() as u8];
                            addons.extend_from_slice(flow.as_bytes());
                            header.push(addons.len() as u8);
                            header.extend_from_slice(&addons);
                        } else {
                            header.push(0); // addons length
                        }
                        header.push(0x03); // CommandMux
                        let header_len = header.len() as u64;
                        stream.write_all(&header).await?;
                        let vision_uuid = if flow.as_deref() == Some("xtls-rprx-vision") {
                            Some(protocol::parse_uuid_pub(&uuid))
                        } else {
                            None
                        };
                        let stream = proto::outbound::vision::wrap_vless_response(
                            stream,
                            vision_uuid,
                            header_len,
                        );
                        let (read, write) = tokio::io::split(stream);
                        Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Xudp(
                            Box::new(proto_udp::XudpPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(read),
                                destination: dst.clone(),
                                first: std::sync::atomic::AtomicBool::new(true),
                                last_dst: tokio::sync::Mutex::new(None),
                            }),
                        )))
                    }
                    // packetaddr/plain PacketConn: upstream
                    // WritePacketRequest writes zero addons and
                    // does not wrap vision padding, so flow is
                    // silently ignored on these paths (mirrored).
                    Some("packetaddr") => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        // PacketConn to the packetaddr magic address.
                        protocol::vless_packet_request(
                            &mut stream,
                            &uuid,
                            "sp.packet-addr.v2fly.arpa",
                            0,
                        )
                        .await?;
                        let (read, write) = tokio::io::split(stream);
                        let inner =
                            proto_udp::PacketConnKind::Vless(Box::new(proto_udp::VlessPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(proto_udp::VlessRead {
                                    half: read,
                                    response_read: false,
                                }),
                                destination: dst.clone(),
                            }));
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::PacketAddr {
                                inner: Box::new(inner),
                            },
                        ))
                    }
                    Some("") => {
                        protocol::vless_packet_request(&mut stream, &uuid, &dst.host, dst.port)
                            .await?;
                        let (read, write) = tokio::io::split(stream);
                        Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Vless(
                            Box::new(proto_udp::VlessPacket {
                                write: tokio::sync::Mutex::new(write),
                                read: tokio::sync::Mutex::new(proto_udp::VlessRead {
                                    half: read,
                                    response_read: false,
                                }),
                                destination: dst.clone(),
                            }),
                        )))
                    }
                    Some(other) => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                server_ports,
                hop_interval,
                hop_interval_max,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                realm,
                bbr_profile,
                brutal_debug,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::hysteria2_listen_packet(
                    &ctx,
                    &cache,
                    &quic::Hysteria2Params {
                        server: &server,
                        server_port,
                        up_mbps,
                        down_mbps,
                        obfs_password: obfs_password.as_deref(),
                        password: &password,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                        detour: detour.as_deref(),
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        hop_interval_max: parse_hop_interval(
                            hop_interval_max.as_deref(),
                            "hop_interval_max",
                        )?,
                        gecko: (obfs_type == "gecko").then_some((
                            if obfs_min_packet_size > 0 {
                                obfs_min_packet_size as usize
                            } else {
                                512
                            },
                            if obfs_max_packet_size > 0 {
                                obfs_max_packet_size as usize
                            } else {
                                1200
                            },
                        )),
                        realm: realm.as_ref(),
                        bbr_profile: &bbr_profile,
                        brutal_debug,
                        log_tag: common::instance_log_tag("outbound", "hysteria2", tag),
                    },
                    inbound,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                udp_over_stream,
                zero_rtt_handshake,
                heartbeat,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let params = quic::TuicParams {
                    server: &server,
                    server_port,
                    uuid: &uuid,
                    password: &password,
                    congestion_control: &congestion_control,
                    udp_relay_mode: &udp_relay_mode,
                    udp_over_stream,
                    zero_rtt_handshake,
                    heartbeat: heartbeat.as_deref(),
                    tls,
                    quic: &quic_options,
                    domain_resolver: domain_resolver.as_ref(),
                    detour: detour.as_deref(),
                };
                if udp_over_stream {
                    // protocol/tuic/outbound.go: UoT v2 over a
                    // TUIC stream to the magic destination.
                    let conn =
                        quic::tuic_udp_over_stream(&ctx, &cache, &params, dst, inbound).await?;
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        conn,
                    )));
                }
                let session = quic::tuic_listen_packet(&ctx, &cache, &params, inbound).await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Vmess {
                server,
                server_port,
                uuid,
                security,
                alter_id,
                global_padding,
                authenticated_length,
                authenticated_length_mode,
                packet_encoding,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // protocol/vmess/outbound.go ListenPacket.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
                let params = vmess::VmessParams {
                    uuid,
                    security,
                    alter_id,
                    global_padding,
                    authenticated_length,
                    tls_enabled,
                };
                match packet_encoding.as_str() {
                    "" => {
                        let (tx, rx) = vmess::vmess_open_with_mode(
                            stream,
                            &params,
                            &target,
                            vmess::COMMAND_UDP,
                            authenticated_length_mode,
                        )
                        .await?;
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::BoundChannel(Box::new(
                                proto_udp::BoundChannel {
                                    tx,
                                    rx: tokio::sync::Mutex::new(rx),
                                    destination: dst.clone(),
                                },
                            )),
                        ))
                    }
                    "packetaddr" => {
                        if !dst.is_ip() {
                            return Err(msg("packetaddr: domain destination is not supported"));
                        }
                        let magic = Target {
                            host: "sp.packet-addr.v2fly.arpa".into(),
                            port: 0,
                            network: "udp".into(),
                            inbound: inbound.to_string(),
                            meta: Default::default(),
                        };
                        let (tx, rx) = vmess::vmess_open_with_mode(
                            stream,
                            &params,
                            &magic,
                            vmess::COMMAND_UDP,
                            authenticated_length_mode,
                        )
                        .await?;
                        let inner = proto_udp::PacketConnKind::BoundChannel(Box::new(
                            proto_udp::BoundChannel {
                                tx,
                                rx: tokio::sync::Mutex::new(rx),
                                destination: dst.clone(),
                            },
                        ));
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::PacketAddr {
                                inner: Box::new(inner),
                            },
                        ))
                    }
                    "xudp" => {
                        let (tx, rx) = vmess::vmess_open_with_mode(
                            stream,
                            &params,
                            &target,
                            vmess::COMMAND_MUX,
                            authenticated_length_mode,
                        )
                        .await?;
                        Ok(proto_udp::packet_conn(
                            proto_udp::PacketConnKind::XudpChannel(Box::new(
                                proto_udp::XudpChannel {
                                    tx,
                                    read: tokio::sync::Mutex::new(proto_udp::XudpChannelRead {
                                        rx,
                                        buf: Vec::new(),
                                        last_dst: None,
                                    }),
                                    destination: dst.clone(),
                                    first: std::sync::atomic::AtomicBool::new(true),
                                    send_lock: tokio::sync::Mutex::new(()),
                                },
                            )),
                        ))
                    }
                    other => Err(msg(format!("unknown packet encoding: {other}"))),
                }
            }
            Some(OutboundKind::Trojan {
                server,
                server_port,
                password,
                tls,
                transport,
                detour,
                domain_resolver,
                ..
            }) => {
                // protocol/trojan/outbound.go ListenPacket +
                // transport/trojan/protocol.go ClientHandshakePacket:
                // key CRLF CommandUDP socksaddr CRLF, prepended to
                // the first packet frame.
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .dial_transport_stream(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        tls.as_ref(),
                        transport.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                common::addr::check_socks_host(&dst.host)?;
                let mut header = protocol::trojan_key_hex(&password).into_bytes();
                header.extend_from_slice(b"\r\n");
                header.push(0x03); // CommandUDP
                header.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
                header.extend_from_slice(b"\r\n");
                let (read, write) = tokio::io::split(stream);
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Trojan(
                    Box::new(proto_udp::TrojanPacket {
                        write: tokio::sync::Mutex::new(write),
                        read: tokio::sync::Mutex::new(read),
                        pending_header: tokio::sync::Mutex::new(Some(header)),
                    }),
                )))
            }
            Some(OutboundKind::AnyTls {
                server,
                server_port,
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                client_metadata,
                disable_reuse,
                tls,
                detour,
                domain_resolver,
            }) => {
                // protocol/anytls/outbound.go ListenPacket: UoT v2
                // over an anytls stream to the magic destination;
                // request isConnect=false + destination, prepended
                // to the first packet.
                let client = {
                    let mut clients = self.proto_cache.anytls_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(anytls::AnyTlsClient::new(anytls::AnyTlsParams {
                                password: password.clone(),
                                client_metadata: client_metadata.clone(),
                                idle_check_interval: idle_session_check_interval
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                idle_timeout: idle_session_timeout
                                    .as_deref()
                                    .and_then(option::parse_duration)
                                    .unwrap_or_default(),
                                min_idle_session,
                                disable_reuse,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let magic = Target {
                    host: "sp.v2.udp-over-tcp.arpa".into(),
                    port: 0,
                    network: "tcp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let magic_for_connect = magic.clone();
                let stream = client
                    .dial(&magic, move || async move {
                        let magic = magic_for_connect;
                        let stream = engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &magic,
                                depth,
                            )
                            .await?;
                        let tls = tls.as_ref().expect("config requires tls");
                        tls::tls::tls_wrap(stream, tls, &server).await
                    })
                    .await?;
                let mut header = vec![0u8]; // isConnect = false
                header.extend_from_slice(&common::socksaddr(&dst.host, dst.port));
                let (read, write) = tokio::io::split(stream);
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Uot(
                    Box::new(proto_udp::UotPacket::new(write, read, Some(header))),
                )))
            }
            Some(OutboundKind::Ssh { .. }) => {
                Err(msg("ssh outbound: UDP unsupported (TCP only upstream)"))
            }
            Some(kind @ OutboundKind::Http { .. }) => {
                self.http_listen_packet(tag, &kind, dst, inbound, depth)
                    .await
            }
            Some(OutboundKind::ShadowTls { .. }) => Err(msg(
                "shadowtls outbound: UDP unsupported (TCP only upstream)",
            )),

            Some(OutboundKind::Naive {
                server,
                server_port,
                username,
                password,
                insecure_concurrency,
                extra_headers,
                stream_receive_window,
                connection_receive_window,
                connection_rotation_interval,
                udp_over_tcp_enabled,
                udp_over_tcp_version,
                quic: naive_quic,
                quic_congestion_control,
                quic_session_receive_window,
                tls,
                detour,
                domain_resolver,
                ..
            }) => {
                if !udp_over_tcp_enabled {
                    return Err(msg("UDP is not supported unless UDP over TCP is enabled"));
                }
                if naive_quic {
                    // protocol/naive/outbound.go: the UoT client
                    // dialer is the naive dialer itself, h3 here:
                    // CONNECT the magic destination over HTTP/3.
                    let params = naive::NaiveParams {
                        username,
                        password,
                        insecure_concurrency,
                        extra_headers,
                        stream_receive_window,
                        connection_receive_window,
                        connection_rotation_interval: naive::resolve_connection_rotation_interval(
                            connection_rotation_interval
                                .as_deref()
                                .and_then(option::parse_duration),
                        ),
                        udp_over_tcp_version,
                    };
                    let magic = proto_udp::uot_magic_target(udp_over_tcp_version, inbound);
                    let cache = self.quic_cache(tag);
                    let tls = tls.as_ref().expect("config requires tls");
                    let stream = quic::naive_quic_dial(
                        &ctx,
                        &cache,
                        &quic::NaiveQuicParams {
                            detour: detour.as_deref(),
                            server: &server,
                            server_port,
                            congestion_control: &quic_congestion_control,
                            stream_receive_window,
                            connection_receive_window: connection_receive_window
                                .or(quic_session_receive_window),
                            connection_rotation_interval:
                                naive::resolve_connection_rotation_interval(
                                    connection_rotation_interval
                                        .as_deref()
                                        .and_then(option::parse_duration),
                                ),
                            tls,
                            domain_resolver: domain_resolver.as_ref(),
                        },
                        &params,
                        &magic,
                    )
                    .await?;
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        proto_udp::uot_packet_conn(stream, dst),
                    )));
                }
                let client = {
                    let mut clients = self.proto_cache.naive_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| {
                            Arc::new(naive::NaiveClient::new(naive::NaiveParams {
                                username,
                                password,
                                insecure_concurrency,
                                extra_headers,
                                stream_receive_window,
                                connection_receive_window,
                                connection_rotation_interval:
                                    naive::resolve_connection_rotation_interval(
                                        connection_rotation_interval
                                            .as_deref()
                                            .and_then(option::parse_duration),
                                    ),
                                udp_over_tcp_version,
                            }))
                        })
                        .clone()
                };
                let engine = self.clone();
                let tls = tls.clone();
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let conn = client
                    .listen_packet(dst, move || async move {
                        let stream = engine
                            .connect_naive_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target,
                                depth,
                            )
                            .await?;
                        let mut tls = tls.clone().expect("config requires tls");
                        if tls.alpn.is_empty() {
                            tls.alpn = vec!["h2".to_string()];
                        }
                        tls::tls::tls_wrap(stream, &tls, &server).await
                    })
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Snell {
                server,
                server_port,
                version,
                psk,
                userkey,
                reuse,
                obfs_mode,
                obfs_host,
                mode,
                quic_proxy_mode,
                detour,
                domain_resolver,
            }) => {
                let params = snell::SnellParams {
                    version,
                    psk,
                    userkey,
                    reuse,
                    obfs_mode,
                    obfs_host,
                    mode,
                    quic_proxy_mode,
                    server_port,
                };
                // SBR protocol/snell/outbound.go ListenPacket:
                // v5 and v6+quic_proxy_mode try QUIC-proxy first
                // (lazy), else UDP-over-TCP records.
                let client = {
                    let mut clients = self.proto_cache.snell_clients.lock().unwrap();
                    clients
                        .entry(tag.to_string())
                        .or_insert_with(|| Arc::new(snell::SnellClient::new(params.clone())))
                        .clone()
                };
                // SBR protocol/snell/outbound.go ListenPacket:
                // v5 and v6+quic_proxy_mode try QUIC-proxy first
                // (lazy), else UDP-over-TCP records.
                if version == 5 || (version == 6 && quic_proxy_mode) {
                    let engine = self.clone();
                    let server_udp = server.clone();
                    let detour_udp = detour.clone();
                    let resolver_udp = domain_resolver.clone();
                    let inbound_udp = inbound.to_string();
                    let udp_connect: snell::UdpConnectFn = Arc::new(move || {
                        let engine = engine.clone();
                        let server_udp = server_udp.clone();
                        let detour_udp = detour_udp.clone();
                        let resolver_udp = resolver_udp.clone();
                        let inbound_udp = inbound_udp.clone();
                        Box::pin(async move {
                            engine
                                .datagram_transport(
                                    &server_udp,
                                    server_port,
                                    detour_udp.as_deref(),
                                    resolver_udp.as_ref(),
                                    &inbound_udp,
                                    depth,
                                )
                                .await
                        })
                    });
                    let engine = self.clone();
                    let client_tcp = client.clone();
                    let inbound_tcp = inbound.to_string();
                    let dst_tcp = dst.clone();
                    let tcp_connect: snell::TcpConnectFn = Arc::new(move || {
                        let engine = engine.clone();
                        let client_tcp = client_tcp.clone();
                        let inbound_tcp = inbound_tcp.clone();
                        let dst_tcp = dst_tcp.clone();
                        let server = server.clone();
                        let detour = detour.clone();
                        let domain_resolver = domain_resolver.clone();
                        Box::pin(async move {
                            let target = Target {
                                host: dst_tcp.host.clone(),
                                port: dst_tcp.port,
                                network: "udp".into(),
                                inbound: inbound_tcp,
                                meta: Default::default(),
                            };
                            client_tcp
                                .listen_packet(move || async move {
                                    engine
                                        .connect_server(
                                            &server,
                                            server_port,
                                            detour.as_deref(),
                                            domain_resolver.as_ref(),
                                            &target,
                                            depth,
                                        )
                                        .await
                                })
                                .await
                        })
                    });
                    let conn = snell::SnellQuicProxyPacket::new(
                        params,
                        dst.clone(),
                        udp_connect,
                        tcp_connect,
                    );
                    return Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                        Arc::new(conn),
                    )));
                }
                let engine = self.clone();
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let conn = client
                    .listen_packet(move || async move {
                        engine
                            .connect_server(
                                &server,
                                server_port,
                                detour.as_deref(),
                                domain_resolver.as_ref(),
                                &target,
                                depth,
                            )
                            .await
                    })
                    .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Hysteria {
                server,
                server_port,
                server_ports,
                hop_interval,
                send_bps,
                receive_bps,
                obfs,
                auth,
                tls,
                quic: quic_options,
                domain_resolver,
                detour,
                ..
            }) => {
                let ports = expand_server_ports(&server_ports)?;
                let cache = self.quic_cache(tag);
                let tls = tls.as_ref().expect("config requires tls");
                let session = quic::hysteria1_listen_packet(
                    &ctx,
                    &cache,
                    &quic::Hysteria1Params {
                        detour: detour.as_deref(),
                        server: &server,
                        server_port,
                        server_ports: &ports,
                        hop_interval: parse_hop_interval(hop_interval.as_deref(), "hop_interval")?,
                        send_bps,
                        receive_bps,
                        obfs: &obfs,
                        auth: &auth,
                        tls,
                        quic: &quic_options,
                        domain_resolver: domain_resolver.as_ref(),
                    },
                    dst,
                    inbound,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Quic(
                    session,
                )))
            }
            Some(OutboundKind::Cns {
                server,
                server_port,
                key,
                password,
                flag,
                headers,
                detour,
                domain_resolver,
            }) => {
                // SBR protocol/cns/outbound.go ListenPacket
                // resolves the destination to an IP first.
                let dst_ip = if dst.host.parse::<IpAddr>().is_ok() {
                    dst.clone()
                } else {
                    let resolver = domain_resolver.as_ref().or(self
                        .options
                        .route
                        .default_domain_resolver
                        .as_ref());
                    let ips = self
                        .resolve_domain(
                            &dst.host,
                            resolver.and_then(|r| r.server_tag()),
                            resolver.and_then(|r| r.strategy.as_deref()),
                            inbound,
                            false,
                        )
                        .await?;
                    let ip = ips
                        .into_iter()
                        .next()
                        .ok_or_else(|| msg("cns: destination did not resolve"))?;
                    UdpAddr::new(ip.to_string(), dst.port)
                };
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                let stream = self
                    .connect_server(
                        &server,
                        server_port,
                        detour.as_deref(),
                        domain_resolver.as_ref(),
                        &target,
                        depth,
                    )
                    .await?;
                let conn = cns::cns_listen_packet(
                    stream,
                    &cns::CnsParams {
                        server: server.clone(),
                        key,
                        password,
                        flag,
                        headers,
                    },
                    &dst_ip,
                )
                .await?;
                Ok(proto_udp::packet_conn(proto_udp::PacketConnKind::Generic(
                    conn,
                )))
            }
            Some(OutboundKind::Tor { .. }) => Err(msg(
                "tor outbound: UDP unsupported (protocol/tor ListenPacket returns os.ErrInvalid)",
            )),
            Some(OutboundKind::Tailcat(options)) => self.listen_packet_tailcat(tag, &options).await,
            Some(OutboundKind::Bridge { .. }) => Err(msg("only L3 traffic is supported by bridge")),
            Some(_) => {
                let key = (String::new(), dst.host.clone());
                let leaf = self.resolve_group_network_key(tag, 0, "udp", Some(&key))?;
                Box::pin(self.listen_packet_leaf(&leaf, dst, inbound, depth + 1)).await
            }
            None => Err(msg(format!("unknown outbound: {tag}"))),
        }
    }
}
