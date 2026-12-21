// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- resolved (`service/resolved`) ----

pub(crate) async fn start_resolved(
    engine: &Arc<Engine>,
    service: &option::Service,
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
    engine: &Arc<Engine>,
    service: &option::Service,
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
        common::bind_udp_listener_host_with_options(&host, port, &listen.dialer)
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
        common::spawn_scoped(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, source)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let packet = buf[..n].to_vec();
                let engine = engine.clone();
                let socket = socket.clone();
                let tag = tag.clone();
                common::spawn_scoped(async move {
                    let Ok(query) = crate::dns::Message::decode(&packet) else {
                        return;
                    };
                    if let Ok(response) = engine.dns_exchange(&query, &tag).await {
                        let _ = socket.send_to(&response.encode(), source).await;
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
                let Ok(query) = crate::dns::Message::decode(&packet) else {
                    return;
                };
                match engine.dns_exchange(&query, &tag).await {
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
