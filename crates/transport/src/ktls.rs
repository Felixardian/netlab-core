//! Linux kernel TLS (kTLS) data plane for `kernel_tx` /
//! `kernel_rx` (official: `common/tls` kernel TLS options,
//! IN-34/OUT-20).
//!
//! The handshake itself stays in userspace (the hand-written
//! TLS 1.3 client in `tls13.rs` / server in `ech_server.rs`,
//! which own the application traffic secrets rustls does not
//! expose). Once Finished verifies, the traffic keys are
//! installed into the kernel with `TCP_ULP "tls"` +
//! `SOL_TLS/TLS_TX|TLS_RX` (linux/tls.h) and the selected
//! direction(s) move to the kernel: writes become plaintext
//! `write()`s the kernel encrypts, reads become `recvmsg()`
//! plaintext with the record type in a `TLS_GET_RECORD_TYPE`
//! control message. The non-kernel direction keeps the
//! userspace record layer (kernel TX + userspace RX reads raw
//! ciphertext records; userspace TX + kernel RX writes raw
//! ciphertext records, which the kernel passes through
//! untouched while no TX crypto is installed).
//!
//! KeyUpdate is handled in both modes: a peer KeyUpdate
//! rotates the receive secret (userspace) or is already
//! applied by the kernel (kernel RX, surfaced as a handshake
//! control record); `request_update` answers with our own
//! KeyUpdate under the old keys and then rotates the send
//! secret / reinstalls `TLS_TX` with the new keys, serialized
//! through the single write task so no application record can
//! slip between the KeyUpdate and the rekey.
//!
//! Requirements, all explicit errors (never a silent
//! userspace fallback): Linux with the `tls` ULP available,
//! TLS 1.3 (the hand-written backend), and a bare TCP socket
//! (a detour/proxy/multiplex stream has no socket that speaks
//! TLS to the peer, so installing keys on its fd would be
//! wrong). Cipher suites are the three TLS 1.3 suites, all
//! supported by kTLS (AES-GCM-128/256, ChaCha20-Poly1305).

use common::{msg, BoxStream, CoreError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tls13::{record_header, strip_inner, Suite, ALERT, APPLICATION_DATA, HANDSHAKE};

const SOL_TLS: i32 = 282;
const TLS_TX: i32 = 1;
const TLS_RX: i32 = 2;
const TLS_SET_RECORD_TYPE: i32 = 1;
const TLS_GET_RECORD_TYPE: i32 = 2;
const TCP_ULP: i32 = 31;

/// `struct tls_crypto_info` + cipher-specific tail
/// (linux/tls.h), serialized: version, cipher_type, iv, key,
/// salt, rec_seq. AES-GCM splits the 12-byte TLS IV into
/// salt[4] || iv[8]; ChaCha20-Poly1305 uses the full IV and
/// no salt.
pub(crate) fn crypto_info(suite: Suite, key: &[u8], iv: &[u8], seq: u64) -> Vec<u8> {
    let (cipher_type, iv_part, salt): (u16, &[u8], &[u8]) = match suite {
        Suite::Aes128Sha256 => (51, &iv[4..12], &iv[0..4]),
        Suite::Aes256Sha384 => (52, &iv[4..12], &iv[0..4]),
        Suite::ChaChaSha256 => (54, &iv[0..12], &[]),
    };
    let mut out = Vec::new();
    // linux/tls.h struct tls_crypto_info fields are host-endian
    // __u16 (not wire order); rec_seq below is big-endian.
    out.extend_from_slice(&0x0304u16.to_ne_bytes()); // TLS_1_3_VERSION
    out.extend_from_slice(&cipher_type.to_ne_bytes());
    out.extend_from_slice(iv_part);
    out.extend_from_slice(key);
    out.extend_from_slice(salt);
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

#[cfg(target_os = "linux")]
fn setsockopt(fd: i32, level: i32, name: i32, value: &[u8], what: &str) -> Result<(), CoreError> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(msg(format!(
            "tls kernel_tx/kernel_rx (kTLS): setsockopt {what}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Install one direction's keys. `TCP_ULP` must be selected
/// before either direction; selecting it again is harmless
/// (KeyUpdate rekey only re-sets TLS_TX).
#[cfg(target_os = "linux")]
fn install_direction(
    fd: i32,
    suite: Suite,
    secret: &[u8],
    seq: u64,
    tx: bool,
) -> Result<(), CoreError> {
    let key = suite.expand_label(secret, "key", &[], suite.key_len());
    let iv = suite.expand_label(secret, "iv", &[], 12);
    let info = crypto_info(suite, &key, &iv, seq);
    setsockopt(
        fd,
        SOL_TLS,
        if tx { TLS_TX } else { TLS_RX },
        &info,
        if tx {
            "SOL_TLS/TLS_TX"
        } else {
            "SOL_TLS/TLS_RX"
        },
    )
}

#[cfg(target_os = "linux")]
fn install_ulp(fd: i32) -> Result<(), CoreError> {
    setsockopt(fd, libc::IPPROTO_TCP, TCP_ULP, b"tls\0", "TCP_ULP tls")
}

/// Send one handshake record through the kernel TX path
/// (KeyUpdate): `sendmsg` with a `TLS_SET_RECORD_TYPE`
/// control message so the kernel encrypts it as a handshake
/// record under the currently installed keys.
#[cfg(target_os = "linux")]
fn send_record_type(fd: i32, record_type: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut control = [0u8; 64];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(1) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&message);
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = record_type;
        let sent = libc::sendmsg(fd, &message, 0);
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if sent as usize != payload.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "kTLS KeyUpdate short send",
            ));
        }
    }
    Ok(())
}

/// One `recvmsg` on a kernel-RX socket: (record_type,
/// plaintext). No control message means application data.
/// `Ok(None)` is EOF / close_notify.
#[cfg(target_os = "linux")]
fn recv_record(fd: i32, buf: &mut [u8]) -> std::io::Result<Option<(u8, usize)>> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u8; 64];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() as _;
    let received = unsafe { libc::recvmsg(fd, &mut message, 0) };
    if received < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if received == 0 {
        return Ok(None);
    }
    let mut record_type = APPLICATION_DATA;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&message);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == SOL_TLS && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE {
                record_type = *libc::CMSG_DATA(cmsg);
            }
            cmsg = libc::CMSG_NXTHDR(&message, cmsg);
        }
    }
    Ok(Some((record_type, received as usize)))
}

/// The stream must be a bare TCP socket: only then does its
/// fd speak TLS to the peer. Tagged/proxy/multiplex streams
/// report an fd too, but installing kTLS there would encrypt
/// the wrong hop.
pub(crate) fn require_bare_tcp(stream: &BoxStream) -> Result<i32, CoreError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let any = stream.as_ref().get_ref().as_any();
        any.downcast_ref::<tokio::net::TcpStream>()
            .map(|tcp| tcp.as_raw_fd())
            .ok_or_else(|| {
                msg(
                    "tls kernel_tx/kernel_rx (kTLS) requires a direct TCP connection \
                     (detour/proxy/multiplex streams cannot offload)",
                )
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) is only supported on Linux",
        ))
    }
}

/// Wrap a just-handshaked TLS 1.3 stream with kTLS in the
/// selected direction(s). `write_secret` / `read_secret` are
/// the application traffic secrets for our sending / the
/// peer's sending direction. Application record sequence
/// numbers are still zero in both directions (no application
/// record has been sent or consumed yet; a peer
/// NewSessionTicket already queued is decrypted by the
/// kernel / skipped by the userspace reader as a handshake
/// record, exactly as in `app_bridge`).
pub(crate) fn wrap(
    stream: BoxStream,
    suite: Suite,
    write_secret: Vec<u8>,
    read_secret: Vec<u8>,
    kernel_tx: bool,
    kernel_rx: bool,
) -> Result<BoxStream, CoreError> {
    debug_assert!(kernel_tx || kernel_rx);
    let fd = require_bare_tcp(&stream)?;
    #[cfg(target_os = "linux")]
    {
        install_ulp(fd)?;
        if kernel_tx {
            install_direction(fd, suite, &write_secret, 0, true)?;
        }
        if kernel_rx {
            install_direction(fd, suite, &read_secret, 0, false)?;
        }
        Ok(bridge(
            stream,
            fd,
            suite,
            write_secret,
            read_secret,
            kernel_tx,
            kernel_rx,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, suite, write_secret, read_secret, kernel_tx, kernel_rx);
        Err(msg(
            "tls kernel_tx/kernel_rx (kTLS) is only supported on Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn bridge(
    stream: BoxStream,
    fd: i32,
    suite: Suite,
    write_secret: Vec<u8>,
    read_secret: Vec<u8>,
    kernel_tx: bool,
    kernel_rx: bool,
) -> BoxStream {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    // Dup for recvmsg/sendmsg/setsockopt; the split halves
    // keep the socket itself alive.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    let async_fd = std::sync::Arc::new(
        tokio::io::unix::AsyncFd::new(owned).expect("kTLS AsyncFd registration"),
    );
    let (ku_tx, mut ku_rx) = tokio::sync::mpsc::channel::<()>(4);

    // Write task: sole writer, so KeyUpdate + rekey are
    // serialized against application records.
    let write_fd = async_fd.clone();
    runtime::spawn_scoped(async move {
        use std::os::fd::AsRawFd;
        let mut secret = write_secret;
        let mut seq: u64 = 0;
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                biased;
                ku = ku_rx.recv() => {
                    if ku.is_none() {
                        break;
                    }
                    // KeyUpdate(request_update=0) under the
                    // old keys, then rotate.
                    let message = [24u8, 0, 0, 1, 0];
                    let sent = if kernel_tx {
                        send_record_type(write_fd.as_raw_fd(), HANDSHAKE, &message).is_ok()
                    } else {
                        let key = suite.expand_label(&secret, "key", &[], suite.key_len());
                        let iv = suite.expand_label(&secret, "iv", &[], 12);
                        let mut inner = message.to_vec();
                        inner.push(HANDSHAKE);
                        let header = record_header(APPLICATION_DATA, inner.len() + 16);
                        match suite.aead(&key, &iv, seq, &header, &inner, true) {
                            Ok(cipher) => {
                                wr.write_all(&header).await.is_ok()
                                    && wr.write_all(&cipher).await.is_ok()
                            }
                            Err(_) => false,
                        }
                    };
                    if !sent {
                        break;
                    }
                    secret = suite.expand_label(&secret, "traffic upd", &[], suite.hash_len());
                    seq = 0;
                    if kernel_tx
                        && install_direction(write_fd.as_raw_fd(), suite, &secret, 0, true)
                            .is_err()
                    {
                        break;
                    }
                }
                read = app_rd.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if kernel_tx {
                                if wr.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            } else {
                                let key = suite.expand_label(&secret, "key", &[], suite.key_len());
                                let iv = suite.expand_label(&secret, "iv", &[], 12);
                                let mut inner = buf[..n].to_vec();
                                inner.push(APPLICATION_DATA);
                                let header = record_header(APPLICATION_DATA, inner.len() + 16);
                                let Ok(cipher) =
                                    suite.aead(&key, &iv, seq, &header, &inner, true)
                                else {
                                    break;
                                };
                                seq += 1;
                                if wr.write_all(&header).await.is_err()
                                    || wr.write_all(&cipher).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });

    // Read task.
    runtime::spawn_scoped(async move {
        use std::os::fd::AsRawFd;
        let mut secret = read_secret;
        let mut seq: u64 = 0;
        let mut buf = vec![0u8; 16384 + 2048];
        'outer: loop {
            if kernel_rx {
                let mut guard = match async_fd.readable().await {
                    Ok(guard) => guard,
                    Err(_) => break,
                };
                let result = guard.try_io(|inner| recv_record(inner.as_raw_fd(), &mut buf));
                let (record_type, n) = match result {
                    Ok(Ok(Some(pair))) => pair,
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                };
                match record_type {
                    APPLICATION_DATA => {
                        if app_wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    HANDSHAKE => {
                        // NewSessionTicket (ignore) or
                        // KeyUpdate (kernel already rekeyed
                        // RX; answer if requested).
                        if n >= 5 && buf[0] == 24 && buf[4] == 1 {
                            let _ = ku_tx.send(()).await;
                        }
                    }
                    ALERT => break,
                    _ => {}
                }
            } else {
                let mut header = [0u8; 5];
                if rd.read_exact(&mut header).await.is_err() {
                    break;
                }
                let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                if len > 16384 + 2048 {
                    break;
                }
                let mut payload = vec![0u8; len];
                if rd.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match header[0] {
                    APPLICATION_DATA => {
                        let key = suite.expand_label(&secret, "key", &[], suite.key_len());
                        let iv = suite.expand_label(&secret, "iv", &[], 12);
                        let Ok(plain) = suite.aead(&key, &iv, seq, &header, &payload, false) else {
                            break;
                        };
                        seq += 1;
                        let Ok((content, inner_type)) = strip_inner(&plain) else {
                            break;
                        };
                        match inner_type {
                            APPLICATION_DATA => {
                                if app_wr.write_all(content).await.is_err() {
                                    break;
                                }
                            }
                            HANDSHAKE => {
                                // KeyUpdate may share the
                                // record with nothing else in
                                // practice; scan messages.
                                let mut pos = 0;
                                while pos + 4 <= content.len() {
                                    let msg_len = u32::from_be_bytes([
                                        0,
                                        content[pos + 1],
                                        content[pos + 2],
                                        content[pos + 3],
                                    ]) as usize;
                                    if content[pos] == 24
                                        && msg_len >= 1
                                        && pos + 4 < content.len()
                                        && content[pos + 4] == 1
                                    {
                                        let _ = ku_tx.send(()).await;
                                    }
                                    if content[pos] == 24 {
                                        secret = suite.expand_label(
                                            &secret,
                                            "traffic upd",
                                            &[],
                                            suite.hash_len(),
                                        );
                                        seq = 0;
                                    }
                                    pos += 4 + msg_len;
                                }
                            }
                            ALERT => break 'outer,
                            _ => break 'outer,
                        }
                    }
                    ALERT => break,
                    _ => continue, // CCS etc.
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_info_layouts() {
        let key128 = [0x11u8; 16];
        let iv: Vec<u8> = (0..12).collect();
        let info = crypto_info(Suite::Aes128Sha256, &key128, &iv, 1);
        // version || cipher || iv[4..12] || key || salt iv[0..4] || seq
        assert_eq!(info.len(), 4 + 8 + 16 + 4 + 8);
        assert_eq!(&info[0..2], &0x0304u16.to_ne_bytes());
        assert_eq!(&info[2..4], &51u16.to_ne_bytes());
        assert_eq!(&info[4..12], &iv[4..12]);
        assert_eq!(&info[12..28], &key128);
        assert_eq!(&info[28..32], &iv[0..4]);
        assert_eq!(&info[32..40], &1u64.to_be_bytes());

        let key256 = [0x22u8; 32];
        let info = crypto_info(Suite::Aes256Sha384, &key256, &iv, 0);
        assert_eq!(info.len(), 4 + 8 + 32 + 4 + 8);
        assert_eq!(&info[2..4], &52u16.to_ne_bytes());

        let info = crypto_info(Suite::ChaChaSha256, &key256, &iv, 7);
        assert_eq!(info.len(), 4 + 12 + 32 + 8);
        assert_eq!(&info[2..4], &54u16.to_ne_bytes());
        assert_eq!(&info[4..16], &iv[..]);
        assert_eq!(&info[16..48], &key256);
        assert_eq!(&info[48..56], &7u64.to_be_bytes());
    }

    #[tokio::test]
    async fn non_tcp_stream_errors_explicitly() {
        let (a, _b) = tokio::io::duplex(64);
        let err = match wrap(
            Box::pin(a),
            Suite::Aes128Sha256,
            vec![0u8; 32],
            vec![0u8; 32],
            true,
            true,
        ) {
            Ok(_) => panic!("duplex stream must not offload"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("kTLS"), "{err}");
    }
    #[cfg(target_os = "linux")]
    fn ulp_available() -> bool {
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        install_ulp(client.as_raw_fd()).is_ok()
    }

    /// End-to-end kernel_tx/kernel_rx over loopback TCP in
    /// each direction combination. On a kernel without the
    /// tls ULP (this sandbox), the handshake must fail with
    /// an explicit kTLS setsockopt error — never a silent
    /// userspace fallback.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn kernel_tls_loopback_each_direction() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let available = ulp_available();
        for (kernel_tx, kernel_rx) in [(true, true), (true, false), (false, true)] {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let server_tls = option::InboundTlsOptions {
                enabled: true,
                certificate: vec![cert.cert.pem()],
                key: vec![cert.key_pair.serialize_pem()],
                kernel_tx,
                kernel_rx,
                ..Default::default()
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (mut stream, _) = crate::ech_server::tls_accept_options(
                    Box::pin(stream),
                    &server_tls,
                    &["h2"],
                    None,
                )
                .await
                .map_err(|e| e.to_string())?;
                let mut buf = [0u8; 5];
                stream
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                stream.write_all(&buf).await.map_err(|e| e.to_string())?;
                // Second round trip in the other order.
                stream
                    .write_all(b"world")
                    .await
                    .map_err(|e| e.to_string())?;
                let mut buf = [0u8; 5];
                stream
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                assert_eq!(&buf, b"again");
                Ok::<(), String>(())
            });
            let client_tls = option::TlsOptions {
                enabled: true,
                insecure: true,
                alpn: vec!["h2".into()],
                kernel_tx,
                kernel_rx,
                ..Default::default()
            };
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let result = crate::tls::tls_wrap(Box::pin(stream), &client_tls, "localhost").await;
            if !available {
                let err = match result {
                    Ok(_) => panic!("kTLS must not silently fall back without the tls ULP"),
                    Err(e) => e.to_string(),
                };
                assert!(err.contains("kTLS"), "tx={kernel_tx} rx={kernel_rx}: {err}");
                let _ = server.await;
                continue;
            }
            let mut stream = result.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"world");
            stream.write_all(b"again").await.unwrap();
            server.await.unwrap().unwrap();
        }
    }
}
