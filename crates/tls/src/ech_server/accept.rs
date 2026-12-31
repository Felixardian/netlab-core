//! Split from `ech_server.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

/// TLS 1.3 server handshake over TCP for a classified
/// ClientHello (plain / ECH accepted / ECH rejected),
/// honoring client authentication and kernel_tx/kernel_rx.
pub(crate) async fn tls13_server_accept(
    mut stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    hello_message: Vec<u8>,
    hello: HelloParts,
    mode: ServerMode,
    context: Option<EchContext>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let (hello_message, hello, retried) =
        match retry::negotiate(&mut stream, tls, hello_message, hello, &mode, context).await {
            Ok(result) => result,
            Err(e) => {
                if let Some(alert) = e.alert {
                    send_alert(&mut stream, alert).await;
                }
                return Err(e.error);
            }
        };
    let flight =
        match build_server_flight(tls, default_alpn, &hello_message, &hello, &mode, &[], false) {
            Ok(flight) => flight,
            Err(e) => {
                if let Some(alert) = e.alert {
                    send_alert(&mut stream, alert).await;
                }
                return Err(e.error);
            }
        };
    let suite = flight.suite;
    // Send ServerHello + CCS + encrypted flight (record-split).
    let mut out = vec![HANDSHAKE, 0x03, 0x03];
    out.extend_from_slice(&(flight.server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&flight.server_hello);
    if !retried {
        out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1]);
    }
    let server_key = suite.expand_label(&flight.server_hs, "key", &[], suite.key_len());
    let server_iv = suite.expand_label(&flight.server_hs, "iv", &[], 12);
    for (server_seq, chunk) in flight.flight.chunks(16 * 1024 - 64).enumerate() {
        let mut inner_plain = chunk.to_vec();
        inner_plain.push(HANDSHAKE);
        let header = record_header(APPLICATION_DATA, inner_plain.len() + 16);
        let cipher = suite.aead(
            &server_key,
            &server_iv,
            server_seq as u64,
            &header,
            &inner_plain,
            true,
        )?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&cipher);
    }
    stream.write_all(&out).await?;

    // Client flight; skip CCS and any 0-RTT early-data
    // records (encrypted under early keys, undecryptable
    // here) before the first handshake record decrypts.
    let client_key = suite.expand_label(&flight.client_hs, "key", &[], suite.key_len());
    let client_iv = suite.expand_label(&flight.client_hs, "iv", &[], 12);
    let mut messages: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut skipped_early = 0usize;
    'read: loop {
        let (content_type, payload) = read_record(&mut stream).await?;
        match content_type {
            CHANGE_CIPHER_SPEC => continue,
            APPLICATION_DATA => {
                let header = record_header(APPLICATION_DATA, payload.len());
                let plain = match suite.aead(&client_key, &client_iv, seq, &header, &payload, false)
                {
                    Ok(plain) => plain,
                    Err(_) if seq == 0 => {
                        skipped_early += 1;
                        if skipped_early > 1024 {
                            return Err(msg("tls: too many early-data records"));
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                seq += 1;
                let (content, inner_type) = strip_inner(&plain)?;
                if inner_type != HANDSHAKE {
                    return Err(msg("tls: expected client handshake flight"));
                }
                pending.extend_from_slice(content);
                if pending.len() > 256 * 1024 {
                    return Err(msg("tls: client flight too large"));
                }
                while pending.len() >= 4 {
                    let msg_len =
                        u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
                    if pending.len() < 4 + msg_len {
                        break;
                    }
                    let message: Vec<u8> = pending.drain(..4 + msg_len).collect();
                    let done = message[0] == 20;
                    messages.push((message[0], message[4..].to_vec()));
                    if done {
                        break 'read;
                    }
                }
            }
            _ => return Err(msg("tls: unexpected record before client Finished")),
        }
    }
    // The verified chain is the peer identity; the TCP
    // path does not surface it, but verification (incl.
    // message order/context) is identical to QUIC.
    if let Err(e) =
        verify_client_flight(tls, suite, &flight.transcript, &flight.client_hs, &messages)
    {
        if let Some(alert) = e.alert {
            send_alert(&mut stream, alert).await;
        }
        return Err(e.error);
    }
    if tls.kernel_tx || tls.kernel_rx {
        return Ok((
            crate::ktls::wrap(
                stream,
                suite,
                flight.server_app,
                flight.client_app,
                tls.kernel_tx,
                tls.kernel_rx,
            )?,
            flight.selected_alpn,
        ));
    }
    let app_client_key = suite.expand_label(&flight.client_app, "key", &[], suite.key_len());
    let app_client_iv = suite.expand_label(&flight.client_app, "iv", &[], 12);
    let app_server_key = suite.expand_label(&flight.server_app, "key", &[], suite.key_len());
    let app_server_iv = suite.expand_label(&flight.server_app, "iv", &[], 12);
    // app_bridge writes with its `client` keys and reads with
    // its `server` keys (client perspective); swap.
    Ok((
        app_bridge(
            stream,
            suite,
            (app_server_key, app_server_iv),
            (app_client_key, app_client_iv),
            Vec::new(),
        ),
        flight.selected_alpn,
    ))
}

/// Accept one inbound TLS connection honoring server ECH
/// and kernel_tx/kernel_rx. Without either this is
/// tls_server_config + tls_accept_alpn. Explicit
/// min_version/max_version 1.0/1.1 errors explicitly before
/// either (TLS 1.0/1.1 support removed); the default
/// minimum stays TLS 1.2.
pub async fn tls_accept_options(
    stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    handshake_timeout: Option<std::time::Duration>,
) -> Result<(BoxStream, Option<String>), CoreError> {
    // None/zero -> official default 15s (C-TLS-1); every
    // branch below (rustls, ECH/kTLS outer) is bounded by
    // the same resolved value.
    let handshake_timeout = common::normalize_tls_handshake_timeout(handshake_timeout);
    // Unified inbound version resolution before reading any
    // ClientHello byte: an explicit TLS 1.0/1.1 bound errors
    // explicitly (support removed, minimum TLS 1.2, no
    // downgrade), and min > max errors instead of one bound
    // winning.
    crate::tls_dispatch::resolve_server_versions(&tls.min_version, &tls.max_version)?;
    let kernel = tls.kernel_tx || tls.kernel_rx;
    if kernel && tls.max_version == "1.2" {
        return Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) requires TLS 1.3 (max_version is 1.2)",
        ));
    }
    if kernel && tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) cannot be combined with reality",
        ));
    }
    if !tls.ech_enabled && !kernel {
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(stream, config, Some(handshake_timeout)).await;
    }
    // The outer timeout bounds the whole ECH/kTLS accept;
    // replay into rustls inherits the remaining budget via
    // the same deadline instead of a fresh default.
    let accept = tls13_accept_outer(stream, tls, default_alpn, handshake_timeout);
    tokio::time::timeout(handshake_timeout, accept)
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

/// Read and classify the first ClientHello, then complete
/// the hand-written TLS 1.3 handshake (ECH accepted /
/// rejected with retry_configs / plain kernel-TLS), or
/// replay verbatim into rustls when the connection needs
/// none of that (no ECH offer and no kTLS: TLS 1.2 clients
/// keep working on an ECH inbound, as upstream).
pub(crate) async fn tls13_accept_outer(
    mut stream: BoxStream,
    tls: &common::InboundTlsOptions,
    default_alpn: &[&str],
    handshake_timeout: std::time::Duration,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let kernel = tls.kernel_tx || tls.kernel_rx;
    // Combinations this path cannot honor, listed together.
    let mut problems = Vec::new();
    if tls.ech_enabled && tls.reality.as_ref().is_some_and(|r| r.enabled) {
        problems.push("reality with ech");
    }
    if tls.ech_enabled && tls.max_version == "1.2" {
        problems.push("tls version below 1.3 with ech");
    }
    if !problems.is_empty() {
        return Err(msg(format!(
            "tls ech: unimplemented combinations: {}",
            problems.join(", ")
        )));
    }
    if kernel {
        crate::ktls::require_bare_tcp(&stream)?;
    }
    let keys = if tls.ech_enabled {
        parse_ech_keys(tls)?
    } else {
        Vec::new()
    };
    // Read the first handshake message (ClientHello), keeping
    // the raw records for verbatim replay into rustls.
    let mut raw_records = Vec::new();
    let mut message = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| msg(format!("tls: read ClientHello: {e}")))?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] == HANDSHAKE && (len == 0 || len > 16384) {
            return Err(msg("tls: invalid ClientHello record size"));
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| msg(format!("tls: read ClientHello: {e}")))?;
        raw_records.extend_from_slice(&header);
        raw_records.extend_from_slice(&payload);
        if header[0] != HANDSHAKE {
            break;
        }
        message.extend_from_slice(&payload);
        if message.len() >= 4 {
            let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if body_len + 4 > 256 * 1024 || message.len() > 4 + body_len {
                return Err(msg("tls: oversized or trailing ClientHello data"));
            }
            if message.len() == 4 + body_len {
                break;
            }
        }
        if message.len() > 256 * 1024 {
            return Err(msg("tls: ClientHello too large"));
        }
    }
    let replay = |stream: BoxStream, raw_records: Vec<u8>| PrependStream {
        prefix: std::io::Cursor::new(raw_records),
        inner: stream,
    };
    let outer = if message.len() > 4 && message[0] == 1 {
        parse_hello_body(&message[4..]).ok()
    } else {
        None
    };
    let Some(outer) = outer else {
        if kernel {
            return Err(msg("tls kernel_tx/kernel_rx (kTLS): malformed ClientHello"));
        }
        let config = crate::tls::tls_server_config(tls, default_alpn)?;
        return crate::tls::tls_accept_alpn(
            Box::pin(replay(stream, raw_records)),
            config,
            Some(handshake_timeout),
        )
        .await;
    };
    if tls.ech_enabled {
        let mut context = None;
        if let Some((inner_message, inner)) =
            decrypt_with_context(&message, &outer, &keys, None, &mut context)
                .map_err(|e| e.error)?
        {
            return tls13_server_accept(
                stream,
                tls,
                default_alpn,
                inner_message,
                inner,
                ServerMode::EchAccepted,
                context,
            )
            .await;
        }
        let offered_ech = outer.extensions.iter().any(|e| e.ext_type == EXT_ECH);
        if offered_ech
            && hello_u16_list(&outer, 43)
                .map_err(|e| e.error)?
                .contains(&0x0304)
        {
            // ECH rejected (GREASE, unknown config, or
            // undecryptable): outer hello authenticated for
            // the public name, retry_configs in
            // EncryptedExtensions (RFC 9849 §7.1, Go
            // crypto/tls echRetryConfigs).
            return tls13_server_accept(
                stream,
                tls,
                default_alpn,
                message,
                outer,
                ServerMode::EchRejected {
                    retry_configs: ech_config_list(&keys),
                },
                None,
            )
            .await;
        }
    }
    if kernel {
        return tls13_server_accept(
            stream,
            tls,
            default_alpn,
            message,
            outer,
            ServerMode::Plain,
            None,
        )
        .await;
    }
    // No ECH offer (or a pre-1.3 hello): rustls, verbatim.
    let config = crate::tls::tls_server_config(tls, default_alpn)?;
    crate::tls::tls_accept_alpn(
        Box::pin(replay(stream, raw_records)),
        config,
        Some(handshake_timeout),
    )
    .await
}
