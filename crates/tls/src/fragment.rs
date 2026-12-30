//! TLS fragment/record_fragment and route spoof wrapping
//! (official: `common/tlsfragment`, `common/tlsspoof`;
//! split from `tls.rs`, layout batch 3, pure move).

use common::msg;
use common::BoxStream;
use common::CoreError;
use common::TlsOptions;
use std::future::Future as _;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use tokio::io::AsyncRead;
use tokio::io::AsyncWrite;
use tokio::io::ReadBuf;
/// Route-action TLS fragmentation (adapter.InboundContext
/// TLSFragment/TLSRecordFragment/TLSFragmentFallbackDelay from
/// route/route-options/bypass actions): OR-ed with the
/// outbound TLS fragment fields for this connection.
#[derive(Debug, Clone, Default)]
pub struct RouteTlsFragment {
    pub fragment: bool,
    pub record_fragment: bool,
    pub disorder_fragment: bool,
    pub fallback_delay: Option<std::time::Duration>,
    /// Route-action tls_spoof/tls_spoof_method
    /// (adapter.InboundContext TLSSpoof/TLSSpoofMethod).
    pub spoof: Option<String>,
    pub spoof_method: Option<String>,
    /// Set when a TLS dial inside the scope consumed the
    /// route spoof (injected before its ClientHello), so
    /// the engine does not inject a second fake hello on
    /// the returned stream; when no TLS dial consumed it
    /// (direct outbound), the engine wraps the returned
    /// stream and the user's own ClientHello is spoofed.
    pub spoof_consumed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

tokio::task_local! {
    static ROUTE_TLS_FRAGMENT: RouteTlsFragment;
}

impl RouteTlsFragment {
    /// Keep the same consumed flag when a deep dial resumes in a child task.
    pub fn current() -> Self {
        ROUTE_TLS_FRAGMENT
            .try_with(Clone::clone)
            .unwrap_or_default()
    }
}

pub async fn with_route_tls_fragment<'a, T>(
    fragment: RouteTlsFragment,
    future: Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>,
) -> T {
    ROUTE_TLS_FRAGMENT.scope(fragment, future).await
}

pub(crate) fn maybe_fragment(stream: BoxStream, tls: &TlsOptions) -> Result<BoxStream, CoreError> {
    let route = ROUTE_TLS_FRAGMENT
        .try_with(|fragment| fragment.clone())
        .unwrap_or_default();
    // D-09: outbound and route methods are separate layers
    // upstream (route wraps outside the outbound's own
    // fragment conn); each fragments independently instead
    // of merging into one method with disorder precedence.
    let outbound_delay = if tls.fragment_fallback_delay.is_empty() {
        std::time::Duration::from_millis(500) // C.TLSFragmentFallbackDelay
    } else {
        common::parse_duration(&tls.fragment_fallback_delay)
            .unwrap_or(std::time::Duration::from_millis(500))
    };
    let route_delay = route
        .fallback_delay
        .unwrap_or(std::time::Duration::from_millis(500));
    let mut stream = fragment_layer(
        stream,
        tls.disorder_fragment,
        tls.fragment,
        tls.record_fragment,
        outbound_delay,
    )?;
    stream = fragment_layer(
        stream,
        route.disorder_fragment,
        route.fragment,
        route.record_fragment,
        route_delay,
    )?;
    Ok(stream)
}

fn fragment_layer(
    stream: BoxStream,
    disorder: bool,
    split_packet: bool,
    split_record: bool,
    delay: std::time::Duration,
) -> Result<BoxStream, CoreError> {
    if !disorder && !split_packet && !split_record {
        return Ok(stream);
    }
    #[cfg(windows)]
    if disorder {
        // D-09 deviation: official disorder works on Windows
        // (different split point, winsock TTL); our raw-fd
        // plumbing is unix-only, so fail explicitly instead
        // of silently skipping the TTL drop.
        return Err(msg("TLS disorder is unsupported on Windows"));
    }
    // Keep the underlay fd reachable through the
    // fragment layer (tls_spoof injects on it).
    let underlay_fd = common::box_stream_raw_fd(&stream);
    if disorder && underlay_fd.is_none() {
        // common/tlsfragment NewConn: disorder needs the
        // raw TCP socket to drop the first byte's TTL.
        return Err(msg("TLS disorder requires a direct TCP connection"));
    }
    Ok(common::preserve_raw_fd(
        Box::pin(FragmentStream {
            inner: stream,
            split_packet: split_packet && !disorder,
            split_record: split_record && !disorder,
            disorder,
            fd: underlay_fd,
            ttl_phase: 0,
            ttl_restore: None,
            delay,
            hellos_written: 0,
            dummy_ccs_written: false,
            pending: Vec::new(),
            pending_pos: 0,
            accepted: None,
            sleep: None,
        }),
        underlay_fd,
    ))
}

/// common/tlsfragment: split the first ClientHello inside the SNI
/// labels, either as separate TCP writes with fallback delay
/// (fragment) or as multiple TLS records (record_fragment).
///
/// Write contract: a fragmented first write is accepted into
/// `pending` as a whole, but `poll_write` only reports it
/// consumed once every chunk has actually drained to the
/// inner stream. Until then it returns `Pending` (the caller
/// retries the same buffer, per the AsyncWrite contract, and
/// the retry just continues draining). Reporting consumption
/// early — the old behavior — let the TLS stack move on to
/// reading while chunks sat queued behind the fallback-delay
/// sleep nobody polled (fragment+tls13 deadlock), and a
/// following write that found `pending` non-empty was
/// reported consumed and dropped. `poll_flush` and
/// `poll_shutdown` drain `pending` before completing, so no
/// accepted byte is ever discarded.
///
/// Disorder instead sends the first ClientHello byte with
/// TTL/hop-limit 1 (it expires in transit, leaving a hole a
/// middlebox cannot reassemble the SNI from), restores the
/// TTL, then sends the rest; the retransmission of the first
/// byte, at normal TTL, completes the hello at the server.
pub(crate) struct FragmentStream {
    pub(crate) inner: BoxStream,
    pub(crate) split_packet: bool,
    pub(crate) split_record: bool,
    pub(crate) disorder: bool,
    pub(crate) fd: Option<i32>,
    /// 0 = TTL not yet dropped, 1 = low-TTL byte in flight,
    /// 2 = waiting for send + restore, 3 = restored.
    pub(crate) ttl_phase: u8,
    pub(crate) ttl_restore: Option<(i32, i32, i32)>,
    pub(crate) delay: std::time::Duration,
    /// ClientHellos fragmented so far; official
    /// tlsfragment fragments the first hello and the
    /// HelloRetryRequest second hello, then passes through.
    pub(crate) hellos_written: u8,
    pub(crate) dummy_ccs_written: bool,
    pub(crate) pending: Vec<Vec<u8>>,
    pub(crate) pending_pos: usize,
    /// Length of the in-progress fragmented write already
    /// taken into `pending`; set until it fully drains (or
    /// errors), so a retry/flush/shutdown never re-queues or
    /// loses it.
    pub(crate) accepted: Option<usize>,
    pub(crate) sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

pub(crate) fn sni_split_point(hello: &[u8]) -> Option<usize> {
    // Locate SNI extension value in the ClientHello record.
    if hello.len() < 5 || hello[0] != 22 {
        return None;
    }
    let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    let record = hello.get(5..5 + record_len)?;
    if record.first() != Some(&1) {
        return None;
    }
    let mut pos = 4 + 2 + 32;
    let sid_len = *record.get(pos)? as usize;
    pos += 1 + sid_len;
    let cipher_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let comp_len = *record.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos + ext_len;
    while pos + 4 <= ext_end && pos + 4 <= record.len() {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let data_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        if ext_type == 0 {
            // server_name list: u16 len, type u8, u16 len, name
            let name_start = pos + 4 + 2 + 1 + 2;
            let name_len =
                u16::from_be_bytes([*record.get(pos + 4 + 3)?, *record.get(pos + 4 + 4)?]) as usize;
            let name = record.get(name_start..name_start + name_len)?;
            let name_str = std::str::from_utf8(name).ok()?;
            // D-09: official conn.go cuts once, at a random
            // offset inside the first label only.
            let label = name_str.split('.').next().unwrap_or_default();
            if label.is_empty() {
                return None;
            }
            let at = (crate::tls13::rand_bytes(1)[0] as usize) % label.len();
            return Some(5 + name_start + at);
        }
        pos += 4 + data_len;
    }
    None
}

impl FragmentStream {
    fn fragment_hello(&self, buf: &[u8], prefix_len: usize) -> Option<Vec<Vec<u8>>> {
        let hello = &buf[prefix_len..];
        if self.disorder {
            // Only a TLS handshake record is disordered; any
            // other write passes through untouched.
            if hello.len() <= 5 || hello[0] != 22 || hello[1] != 3 || hello[5] != 1 {
                return None;
            }
            return Some(vec![
                buf[..prefix_len + 1].to_vec(),
                buf[prefix_len + 1..].to_vec(),
            ]);
        }
        let split = prefix_len + sni_split_point(hello)?;
        let record_len = prefix_len + 5 + u16::from_be_bytes([hello[3], hello[4]]) as usize;
        if split <= prefix_len + 5 || split >= record_len {
            return None;
        }
        if self.split_record {
            // common/tlsfragment/conn.go writeRecords: a single write
            // containing both records, preserving any CCS and suffix.
            // The pending cursor still handles short writes/backpressure.
            let mut records = Vec::with_capacity(buf.len() + 5);
            records.extend_from_slice(&buf[..split]);
            let first_len = split - prefix_len - 5;
            records[prefix_len + 3..prefix_len + 5]
                .copy_from_slice(&(first_len as u16).to_be_bytes());
            records.extend_from_slice(&hello[..3]);
            records.extend_from_slice(&((record_len - split) as u16).to_be_bytes());
            records.extend_from_slice(&buf[split..]);
            Some(vec![records])
        } else {
            Some(vec![buf[..split].to_vec(), buf[split..].to_vec()])
        }
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() && self.accepted.is_none() {
            return Poll::Ready(Ok(0));
        }
        // Retry of the in-progress fragmented write (or a
        // write after flush/shutdown already drained it):
        // `buf` is already queued in `pending`; never queue
        // or drop it again, just finish draining.
        if let Some(total) = self.accepted {
            return match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {
                    self.accepted = None;
                    Poll::Ready(Ok(total))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
        if self.hellos_written >= 2 {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        // D-09: HelloRetryRequest flow (tlsfragment conn.go):
        // a dummy ChangeCipherSpec may precede the second
        // ClientHello, alone or prefixed to it; the second
        // hello fragments too, then the layer passes through.
        let is_dummy_ccs = buf.len() >= 6
            && buf[0] == 20
            && buf[1] == 3
            && buf[3] == 0
            && buf[4] == 1
            && buf[5] == 1;
        let mut prefix_len = 0;
        if self.hellos_written == 1 && !self.dummy_ccs_written && is_dummy_ccs {
            self.dummy_ccs_written = true;
            if buf.len() == 6 {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            prefix_len = 6;
        }
        self.hellos_written += 1;
        if self.disorder && self.ttl_phase == 3 {
            self.ttl_phase = 0;
        }
        match self.fragment_hello(buf, prefix_len) {
            Some(chunks) => {
                self.pending = chunks;
                self.pending_pos = 0;
                self.accepted = Some(buf.len());
                self.poll_write(cx, buf)
            }
            None => Pin::new(&mut self.inner).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Drain queued fragments before shutting the inner
        // stream down; accepted bytes must not be discarded.
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl FragmentStream {
    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.pending.is_empty() {
            if let Some(sleep) = &mut self.sleep {
                match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => self.sleep = None,
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.disorder && self.ttl_phase == 0 {
                match disorder_set_ttl(self.fd, 1) {
                    Ok(restore) => {
                        self.ttl_restore = Some(restore);
                        self.ttl_phase = 1;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            if self.disorder && self.ttl_phase == 2 {
                // The low-TTL byte must actually leave before
                // the TTL is restored, or it would be sent at
                // the restored TTL (waitForSend upstream).
                match disorder_send_pending(self.fd) {
                    Ok(true) => {
                        self.sleep = Some(Box::pin(tokio::time::sleep(
                            std::time::Duration::from_millis(1),
                        )));
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                if let Some((level, name, original)) = self.ttl_restore.take() {
                    if let Err(e) = disorder_restore_ttl(self.fd, level, name, original) {
                        return Poll::Ready(Err(e));
                    }
                }
                self.ttl_phase = 3;
            }
            let chunk_len = self.pending[0].len();
            let result = {
                let chunk = &self.pending[0][self.pending_pos..];
                Pin::new(&mut self.inner).poll_write(cx, chunk)
            };
            match result {
                Poll::Ready(Ok(0)) => {
                    self.pending.clear();
                    self.pending_pos = 0;
                    self.accepted = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "tls fragment: inner stream wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                    if self.pending_pos >= chunk_len {
                        self.pending.remove(0);
                        self.pending_pos = 0;
                        if self.disorder && self.ttl_phase == 1 {
                            self.ttl_phase = 2;
                        } else if self.split_packet && !self.pending.is_empty() {
                            self.sleep = Some(Box::pin(tokio::time::sleep(self.delay)));
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    // Part of the hello may already be on the
                    // wire; the stream is unusable either way.
                    // Drop the queue so a retry cannot resend
                    // chunks that already went out.
                    self.pending.clear();
                    self.pending_pos = 0;
                    self.accepted = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Disorder TTL control on the underlay TCP socket
/// (common/tlsfragment/disorder.go writeWithLowTTL): read the
/// current TTL/hop-limit, drop it to 1 for the first
/// ClientHello byte, restore it for the rest.
#[cfg(unix)]
pub(crate) fn disorder_ttl_option(fd: i32) -> std::io::Result<(i32, i32)> {
    // Family from the peer address: IP_TTL for IPv4,
    // IPV6_UNICAST_HOPS for IPv6 (an IPv4-mapped peer still
    // takes the IPv6 option on a v6 socket).
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getpeername(
            fd,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if i32::from(storage.ss_family) == libc::AF_INET6 {
        Ok((libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS))
    } else {
        Ok((libc::IPPROTO_IP, libc::IP_TTL))
    }
}

#[cfg(unix)]
fn disorder_set_ttl(fd: Option<i32>, ttl: i32) -> std::io::Result<(i32, i32, i32)> {
    let fd = fd.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS disorder requires a direct TCP connection",
        )
    })?;
    let (level, name) = disorder_ttl_option(fd)?;
    let mut original: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            &mut original as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    disorder_restore_ttl(Some(fd), level, name, ttl)?;
    Ok((level, name, original))
}

#[cfg(not(unix))]
fn disorder_set_ttl(_fd: Option<i32>, _ttl: i32) -> std::io::Result<(i32, i32, i32)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TLS disorder requires a direct TCP connection",
    ))
}

#[cfg(unix)]
fn disorder_restore_ttl(fd: Option<i32>, level: i32, name: i32, ttl: i32) -> std::io::Result<()> {
    let fd = fd.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TLS disorder requires a direct TCP connection",
        )
    })?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &ttl as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn disorder_restore_ttl(
    _fd: Option<i32>,
    _level: i32,
    _name: i32,
    _ttl: i32,
) -> std::io::Result<()> {
    Ok(())
}

/// True while bytes are still queued unsent on the socket
/// (SIOCOUTQ unsent send-buffer bytes, wait_linux.go
/// waitForSend's tcpi_notsent_bytes check; libc has no
/// tcp_info on Android, and the kernel struct layout is
/// not stable across the two). Other platforms report
/// false, like the upstream stub.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn disorder_send_pending(fd: Option<i32>) -> std::io::Result<bool> {
    let Some(fd) = fd else { return Ok(false) };
    let mut unsent: libc::c_int = 0;
    // SIOCOUTQ/TIOCOUTQ (libc exports neither name on all targets).
    let rc = unsafe { libc::ioctl(fd, 0x5411, &mut unsent) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsent != 0)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn disorder_send_pending(_fd: Option<i32>) -> std::io::Result<bool> {
    Ok(false)
}

/// Effective spoof for one TLS dial: the outbound's own
/// tls.spoof wins, else the route-action tls_spoof from
/// the task-local scope. Wraps `stream` (already
/// fragment-wrapped, so the spoof layer sees the whole
/// ClientHello as its template and injects before the
/// first fragment) or errors explicitly when spoof is
/// configured but cannot run (no underlay TCP fd, or a
/// non-Linux/Android platform — the resolver already
/// rejects the outbound-field form there; the route form
/// is checked here).
pub fn maybe_spoof(stream: BoxStream, tls: Option<&TlsOptions>) -> Result<BoxStream, CoreError> {
    let route = ROUTE_TLS_FRAGMENT
        .try_with(|fragment| fragment.clone())
        .unwrap_or_default();
    let (spoof, method) = match tls {
        Some(tls) if !tls.spoof.is_empty() || !tls.spoof_method.is_empty() => {
            (tls.spoof.as_str(), tls.spoof_method.as_str())
        }
        _ => (
            route.spoof.as_deref().unwrap_or_default(),
            route.spoof_method.as_deref().unwrap_or_default(),
        ),
    };
    let Some((fake_sni, method)) = crate::tls_spoof::parse_options(spoof, method)? else {
        return Ok(stream);
    };
    wrap_spoof(stream, fake_sni, method, Some(&route))
}

/// Wrap a returned dial stream with the route-action
/// tls_spoof when no TLS dial inside the scope consumed
/// it (direct outbound: the first write is the user's own
/// ClientHello). `route` is the scope the engine opened
/// around the dial.
pub fn wrap_route_spoof(
    stream: BoxStream,
    route: &RouteTlsFragment,
) -> Result<BoxStream, CoreError> {
    if route
        .spoof_consumed
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Ok(stream);
    }
    let Some((fake_sni, method)) = crate::tls_spoof::parse_options(
        route.spoof.as_deref().unwrap_or_default(),
        route.spoof_method.as_deref().unwrap_or_default(),
    )?
    else {
        return Ok(stream);
    };
    wrap_spoof(stream, fake_sni, method, Some(route))
}

fn wrap_spoof(
    stream: BoxStream,
    fake_sni: String,
    method: crate::tls_spoof::SpoofMethod,
    route: Option<&RouteTlsFragment>,
) -> Result<BoxStream, CoreError> {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return Err(msg(
            "tls_spoof: raw-socket ClientHello injection is only supported on Linux/Android",
        ));
    }
    let fd = common::box_stream_raw_fd(&stream).ok_or_else(|| {
        msg(
            "tls_spoof: requires an underlay TCP socket (stream has no TCP fd;              QUIC/mux-nested/endpoint streams cannot inject a raw segment)",
        )
    })?;
    if let Some(route) = route {
        route
            .spoof_consumed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let wrapped: BoxStream = Box::pin(crate::tls_spoof::SpoofStream::new(
        stream, fd, fake_sni, method,
    ));
    Ok(common::preserve_raw_fd(wrapped, Some(fd)))
}
