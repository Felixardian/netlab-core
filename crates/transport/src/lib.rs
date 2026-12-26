#![allow(deprecated)]
//! Application transport layer (official: `transport/`):
//! v2ray transports (ws/http/quic/grpc/httpupgrade and SBR
//! xhttp), multiplex sessions (sing-mux), SIP003 plugins,
//! realm NAT traversal. TLS lives in the tls crate, QUIC
//! substrate in the quic crate, userspace IP stack in the
//! netstack crate.

pub mod mux;
pub mod realm;
pub mod sip003;
pub mod stream;
pub mod xhttp;

/// h2 client builder with the shared receive windows
/// (stream 4 MiB / connection 16 MiB, the http/naive
/// outbound defaults from `common::h2_receive_windows`).
/// The bare `h2::client::handshake` defaults to a 64 KiB
/// stream window, which caps a single h2mux / v2ray
/// http/grpc stream at window/RTT.
pub(crate) fn h2_client_builder() -> h2::client::Builder {
    let (stream_window, connection_window) = common::h2_receive_windows(None, None);
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(stream_window);
    builder.initial_connection_window_size(connection_window);
    builder
}

/// Server counterpart of [`h2_client_builder`]: same
/// receive windows for h2mux / v2ray http/grpc inbound
/// streams, instead of the 64 KiB handshake default, plus
/// the inbound concurrent-stream cap (the h2 crate
/// default is unlimited; see
/// `common::H2_SERVER_MAX_CONCURRENT_STREAMS`).
pub(crate) fn h2_server_builder() -> h2::server::Builder {
    let (stream_window, connection_window) = common::h2_receive_windows(None, None);
    let mut builder = h2::server::Builder::new();
    builder.initial_window_size(stream_window);
    builder.initial_connection_window_size(connection_window);
    builder.max_concurrent_streams(common::H2_SERVER_MAX_CONCURRENT_STREAMS);
    builder
}

/// Send `data` on an h2 stream waiting for flow-control
/// capacity, splitting at the granted capacity (same
/// pattern as the http/naive outbound bridges).
/// `SendStream::send_data` alone queues beyond the peer
/// window inside the h2 crate without bound, so a fast
/// local writer against a slow peer grows memory instead
/// of backpressuring the duplex bridge. Returns false
/// when the stream is closed/reset.
pub async fn h2_send_data(
    send_stream: &mut h2::SendStream<bytes::Bytes>,
    mut data: bytes::Bytes,
) -> bool {
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await;
        let capacity = match capacity {
            Some(Ok(capacity)) if capacity > 0 => capacity.min(data.len()),
            _ => return false,
        };
        let chunk = data.split_to(capacity);
        if send_stream.send_data(chunk, false).is_err() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn h2_send_data_waits_for_flow_control_capacity() {
        // Server advertises a 1 KiB stream window and does
        // not read until signalled: a 32 KiB send must stay
        // pending (backpressure) instead of completing by
        // queueing inside the h2 crate, then finish intact
        // once the server drains and releases capacity.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (read_tx, read_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.initial_window_size(1024);
            let mut connection = builder
                .handshake::<_, bytes::Bytes>(server_io)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let driver = tokio::spawn(async move {
                while let Some(request) = connection.accept().await {
                    let _ = request;
                }
            });
            let _ = read_rx.await;
            let mut received = 0usize;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                received += chunk.len();
                let _ = body.flow_control().release_capacity(chunk.len());
                if received >= 32 * 1024 {
                    break;
                }
            }
            driver.abort();
            received
        });
        let (mut send_request, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri("http://example.com/")
            .body(())
            .unwrap();
        let (_response, mut send_stream) = send_request.send_request(request, false).unwrap();
        let payload = bytes::Bytes::from(vec![7u8; 32 * 1024]);
        let mut send = tokio::spawn(async move { h2_send_data(&mut send_stream, payload).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), &mut send)
                .await
                .is_err(),
            "send must wait for capacity, not queue unbounded"
        );
        let _ = read_tx.send(());
        assert!(send.await.unwrap(), "send completes after drain");
        assert_eq!(server.await.unwrap(), 32 * 1024);
        driver.abort();
    }
}
