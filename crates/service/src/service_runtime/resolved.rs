// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- resolved (`service/resolved`) ----

/// 143b: bounded in-flight UDP exchanges; excess datagrams
/// are dropped (counted) instead of spawning unbounded tasks.
pub const RESOLVED_UDP_MAX_IN_FLIGHT: usize = 256;
pub(crate) static RESOLVED_UDP_DROPPED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn resolved_udp_gate() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(RESOLVED_UDP_MAX_IN_FLIGHT))
    })
}

/// Try to admit one UDP exchange; None = drop.
pub fn resolved_udp_try_admit() -> Option<tokio::sync::OwnedSemaphorePermit> {
    match resolved_udp_gate().clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            RESOLVED_UDP_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        }
    }
}

pub(crate) async fn start_resolved(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    // service/resolved/stub.go: non-Linux builds reject the
    // service at construction. Go's linux build tag includes
    // Android, so Android keeps the DNS listener (without the
    // D-Bus registration, which has no system bus there).
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (engine, service);
        return Err(msg("resolved service is only supported on Linux"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        start_resolved_inner(engine, service).await
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn start_resolved_inner(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    // service.go Start: register org.freedesktop.resolve1 on
    // the system bus (failure is a startup error). Android
    // has no system bus; the DNS listener still runs there
    // (deviation, logged).
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    start_resolved_dbus(engine, service.tag.clone()).await?;
    #[cfg(target_os = "android")]
    engine.log_tagged(
        LogLevel::Warn,
        &common::instance_log_tag("service", "resolved", &service.tag),
        "resolved service: no system D-Bus on Android, DNS listener only",
    );
    let listen = service.listen.clone().unwrap_or_default();
    let (host, port) = listen.udp_bind();
    let socket = Arc::new(
        net::bind_udp_listener_host_with_options(&host, port, &listen.dialer)
            .await
            .map_err(|e| msg(format!("resolved listen error: {e}")))?,
    );
    if let Ok(addr) = socket.local_addr() {
        engine
            .service_addrs
            .lock()
            .unwrap()
            .insert(service.tag.clone(), addr);
    }
    {
        let engine = engine.clone();
        let socket = socket.clone();
        let tag = service.tag.clone();
        runtime::spawn_scoped(async move {
            // Host keep-alive: former Arc<Engine> capture
            let _host_keepalive = engine.host();
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let Some(_permit) = resolved_udp_try_admit() else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let engine = engine.clone();
                let socket = socket.clone();
                let tag = tag.clone();
                runtime::spawn_scoped(async move {
                    let _permit = _permit;
                    let Ok(query) = common::Message::decode(&packet) else {
                        return;
                    };
                    if let Ok(response) = engine.host().dns_exchange(&query, &tag).await {
                        if let Ok(wire) = response.encode_udp_response(&query) {
                            let _ = socket.send_to(&wire, source).await;
                        }
                    }
                });
            }
        });
    }
    // TCP listener with length-framed DNS (transport.go).
    let tcp_service = service.clone();
    let tag = tcp_service.tag.clone();
    serve_tcp(engine, &tcp_service, &[], move |engine, mut stream, _| {
        let tag = tag.clone();
        async move {
            loop {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut packet = vec![0u8; len];
                if stream.read_exact(&mut packet).await.is_err() {
                    return;
                }
                let Ok(query) = common::Message::decode(&packet) else {
                    return;
                };
                match engine.host().dns_exchange(&query, &tag).await {
                    Ok(response) => {
                        let encoded = response.encode();
                        let _ = stream
                            .write_all(&(encoded.len() as u16).to_be_bytes())
                            .await;
                        let _ = stream.write_all(&encoded).await;
                        let _ = stream.flush().await;
                    }
                    Err(_) => return,
                }
            }
        }
    })
    .await?;
    Ok(())
}
