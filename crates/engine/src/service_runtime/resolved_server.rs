// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Connect to the system bus, Hello + RequestName
/// org.freedesktop.resolve1 (service.go Start initialize
/// stage). Failure is a startup error, like upstream.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub(crate) async fn start_resolved_dbus(
    engine: &Arc<Engine>,
    tag: String,
) -> Result<(), CoreError> {
    let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .unwrap_or_else(|_| "unix:path=/var/run/dbus/system_bus_socket".into());
    let path = address
        .split(';')
        .find_map(|part| part.strip_prefix("unix:path="))
        .ok_or_else(|| msg(format!("unsupported system bus address: {address}")))?
        .to_string();
    let mut stream = tokio::net::UnixStream::connect(&path)
        .await
        .map_err(|e| msg(format!("connect system bus: {e}")))?;
    // AUTH EXTERNAL with the effective uid, hex-encoded.
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let uid_hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    stream
        .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
        .await
        .map_err(|e| msg(format!("dbus auth: {e}")))?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .map_err(|_| msg("dbus auth: timeout"))?
            .map_err(|e| msg(format!("dbus auth: {e}")))?;
        if n == 0 {
            return Err(msg("dbus auth: connection closed"));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > 4096 {
            return Err(msg("dbus auth: response too long"));
        }
    }
    let line_text = String::from_utf8_lossy(&line).into_owned();
    if !line_text.starts_with("OK ") {
        return Err(msg(format!("dbus auth rejected: {}", line_text.trim())));
    }
    stream
        .write_all(b"BEGIN\r\n")
        .await
        .map_err(|e| msg(format!("dbus begin: {e}")))?;
    let (mut read_half, mut write_half) = stream.into_split();
    let serial = Arc::new(AtomicU64::new(1));
    let next_serial = {
        let serial = serial.clone();
        move || serial.fetch_add(1, Ordering::Relaxed) as u32
    };
    // Hello.
    let hello_serial = next_serial();
    let hello = dbus_encode_message(
        1,
        hello_serial,
        &[
            (
                1,
                "o",
                DbusValue::ObjectPath("/org/freedesktop/DBus".into()),
            ),
            (2, "s", DbusValue::Str("org.freedesktop.DBus".into())),
            (3, "s", DbusValue::Str("Hello".into())),
            (6, "s", DbusValue::Str("org.freedesktop.DBus".into())),
        ],
        "",
        &[],
    );
    write_half
        .write_all(&hello)
        .await
        .map_err(|e| msg(format!("dbus hello: {e}")))?;
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let hello_reply = loop {
        if let Some(result) = dbus_decode_message(&buffer) {
            let (message, consumed) = result.map_err(msg)?;
            buffer.drain(..consumed);
            if message.reply_serial == hello_serial {
                break message;
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), read_half.read(&mut chunk))
            .await
            .map_err(|_| msg("dbus hello: timeout"))?
            .map_err(|e| msg(format!("dbus hello: {e}")))?;
        if n == 0 {
            return Err(msg("dbus hello: connection closed"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    if hello_reply.message_type == 3 {
        return Err(msg(format!(
            "dbus hello failed: {}",
            hello_reply.error_name
        )));
    }
    // RequestName with DO_NOT_QUEUE (4).
    let request_serial = next_serial();
    let request = dbus_encode_message(
        1,
        request_serial,
        &[
            (
                1,
                "o",
                DbusValue::ObjectPath("/org/freedesktop/DBus".into()),
            ),
            (2, "s", DbusValue::Str("org.freedesktop.DBus".into())),
            (3, "s", DbusValue::Str("RequestName".into())),
            (6, "s", DbusValue::Str("org.freedesktop.DBus".into())),
        ],
        "su",
        &[
            DbusValue::Str("org.freedesktop.resolve1".into()),
            DbusValue::Uint32(4),
        ],
    );
    write_half
        .write_all(&request)
        .await
        .map_err(|e| msg(format!("dbus request name: {e}")))?;
    let reply = loop {
        if let Some(result) = dbus_decode_message(&buffer) {
            let (message, consumed) = result.map_err(msg)?;
            buffer.drain(..consumed);
            if message.reply_serial == request_serial {
                break message;
            }
            continue;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), read_half.read(&mut chunk))
            .await
            .map_err(|_| msg("dbus request name: timeout"))?
            .map_err(|e| msg(format!("dbus request name: {e}")))?;
        if n == 0 {
            return Err(msg("dbus request name: connection closed"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    if reply.message_type == 3 {
        return Err(msg(format!(
            "dbus request name failed: {}",
            reply.error_name
        )));
    }
    let reply_code = match reply.body.first() {
        Some(DbusValue::Uint32(v)) => *v,
        _ => 0,
    };
    match reply_code {
        1 => {}
        3 => {
            return Err(msg(
                "D-Bus object already exists, maybe real resolved is running",
            ))
        }
        other => return Err(msg(format!("unknown request name reply: {other}"))),
    }
    // Serve method calls.
    let engine = engine.clone();
    runtime::spawn_scoped(async move {
        let links = engine.dns.resolved_links.clone();
        let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let writer = runtime::spawn_scoped(async move {
            while let Some(frame) = send_rx.recv().await {
                if write_half.write_all(&frame).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        });
        let mut buffer = buffer;
        let mut chunk = [0u8; 16384];
        loop {
            match dbus_decode_message(&buffer) {
                Some(Ok((message, consumed))) => {
                    buffer.drain(..consumed);
                    if message.message_type != 1 {
                        continue;
                    }
                    let engine = engine.clone();
                    let tag = tag.clone();
                    let send_tx = send_tx.clone();
                    let serial = serial.clone();
                    let links = links.clone();
                    runtime::spawn_scoped(async move {
                        let reply = resolve1_dispatch(&engine, &tag, &links, &message).await;
                        let frame = match reply {
                            Ok((signature, values)) => dbus_encode_message(
                                2,
                                serial.fetch_add(1, Ordering::Relaxed) as u32,
                                &[
                                    (5, "u", DbusValue::Uint32(message.serial)),
                                    (6, "s", DbusValue::Str(message.sender.clone())),
                                ],
                                &signature,
                                &values,
                            ),
                            Err((error_name, error_message)) => dbus_encode_message(
                                3,
                                serial.fetch_add(1, Ordering::Relaxed) as u32,
                                &[
                                    (4, "s", DbusValue::Str(error_name)),
                                    (5, "u", DbusValue::Uint32(message.serial)),
                                    (6, "s", DbusValue::Str(message.sender.clone())),
                                ],
                                "s",
                                &[DbusValue::Str(error_message)],
                            ),
                        };
                        let _ = send_tx.send(frame).await;
                    });
                }
                Some(Err(error)) => {
                    engine.log_tagged(
                        LogLevel::Warn,
                        &common::instance_log_tag("service", "resolved", &tag),
                        format!("resolved dbus: {error}"),
                    );
                    break;
                }
                None => match read_half.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                },
            }
        }
        drop(send_tx);
        writer.abort();
    });
    Ok(())
}
