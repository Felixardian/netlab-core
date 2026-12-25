//! Group boundary (official: `protocol/group/`,
//! `common/interrupt`, `common/urltest` as seen from the
//! assembled engine).
//!
//! Phase 3d: the
//! group domain (selector/urltest/loadbalance selection,
//! URLTest health checking, provider dynamic nodes) lives
//! in `crates/group`; everything it needs from the
//! assembled engine that can be said with common/primitive
//! types — leaf dials, logging, the per-box scope, member
//! network support — crosses [`GroupContext`]. The engine
//! implements it; the group crate depends only on the
//! trait and never on the engine. Option-typed queries
//! (outbound kind clones, provider configuration, the
//! dynamic-node factory) are typed in the group crate,
//! which already carries the transitional option
//! dependency (adapter sees no option types, Phase 1b;
//! same split as the dns crate's conditions matcher).
//!
//! Interrupt registration is the reverse direction: dial
//! paths (engine/tunnel) register each connection under
//! the selector/urltest groups resolved along the way
//! through [`GroupConnectionRegistry`], implemented by the
//! group domain, which owns the per-group connection
//! table. [`GROUP_CHAIN`] records those groups during a
//! dial; switching a selection interrupts internal
//! connections always and external (routed inbound) ones
//! only when `interrupt_exist_connections` is set
//! (common/interrupt.Group.Interrupt).

use crate::context::BoxFuture;
use crate::outbound::PacketConn;
use common::{msg, BoxStream, CoreError, LogLevel, Target, TlsOptions, UdpAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

tokio::task_local! {
    /// (groups resolved in this dial, external flag).
    /// Arc<Mutex> keeps the scope Send across await points.
    /// Lives in adapter (Phase 3d) so the group crate
    /// (which records selector/urltest picks) and the
    /// engine dial paths (which open the scope and register
    /// the resulting connection) share one chain; the
    /// semantics are unchanged from the former engine
    /// task-local.
    pub static GROUP_CHAIN: Arc<Mutex<(Vec<String>, bool)>>;
}

/// Groups resolved so far in the current dial scope;
/// empty outside a scope.
pub fn group_chain_snapshot() -> Vec<String> {
    GROUP_CHAIN
        .try_with(|chain| chain.lock().unwrap().0.clone())
        .unwrap_or_default()
}

/// Record a selector/urltest group resolved during this
/// dial (no-op outside a scope; duplicates recorded once).
pub fn record_group_chain(tag: &str) {
    let _ = GROUP_CHAIN.try_with(|chain| {
        let mut chain = chain.lock().unwrap();
        if !chain.0.iter().any(|g| g == tag) {
            chain.0.push(tag.to_string());
        }
    });
}

/// Interrupt handle of one registered connection
/// (common/interrupt): interrupting closes reads (EOF),
/// fails writes/sends, and wakes pending packet receives
/// with an error.
pub struct InterruptHandle {
    closed: AtomicBool,
    notify: Arc<tokio::sync::Notify>,
}

impl InterruptHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            notify: Arc::new(tokio::sync::Notify::new()),
        })
    }
    pub fn interrupt(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl crate::flow::FlowHandle for InterruptHandle {
    fn close_flow(&self) {
        self.interrupt();
    }
    fn is_closed(&self) -> bool {
        InterruptHandle::is_closed(self)
    }
    fn close_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        Some(self.notify.clone())
    }
}

/// Stream wrapper carrying a group interrupt handle.
pub struct InterruptStream {
    pub inner: BoxStream,
    pub handle: Arc<InterruptHandle>,
    /// B-T2: interrupt wakeup registrations kept across
    /// polls per direction. Dropping a Notified deregisters
    /// its waker, so creating one per poll (the old read
    /// path) lost the wakeup, and writes had no registration
    /// at all: a group switch never woke a pending write
    /// (or, in practice, a pending read).
    read_notified: Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    write_notified: Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
}

impl InterruptStream {
    pub fn new(inner: BoxStream, handle: Arc<InterruptHandle>) -> Self {
        Self {
            inner,
            handle,
            read_notified: None,
            write_notified: None,
        }
    }

    /// True when interrupted. Registers the current task on
    /// `notified` before re-checking the flag, so an
    /// interrupt racing this poll either is seen by the
    /// re-check or wakes the registered waker (interrupt
    /// stores the flag before notify_waiters).
    fn poll_interrupted(
        handle: &InterruptHandle,
        notified: &mut Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
        cx: &mut std::task::Context<'_>,
    ) -> bool {
        if handle.is_closed() {
            return true;
        }
        let notified =
            notified.get_or_insert_with(|| Box::pin(handle.notify.clone().notified_owned()));
        if std::future::Future::poll(notified.as_mut(), cx).is_ready() {
            return true;
        }
        handle.is_closed()
    }

    fn interrupted_error() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "connection interrupted by group switch",
        )
    }
}

impl tokio::io::AsyncRead for InterruptStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if Self::poll_interrupted(&this.handle, &mut this.read_notified, cx) {
            return std::task::Poll::Ready(Ok(())); // EOF
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for InterruptStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if Self::poll_interrupted(&this.handle, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::interrupted_error()));
        }
        std::pin::Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if Self::poll_interrupted(&this.handle, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::interrupted_error()));
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if Self::poll_interrupted(&this.handle, &mut this.write_notified, cx) {
            return std::task::Poll::Ready(Err(Self::interrupted_error()));
        }
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Packet connection wrapper carrying a group interrupt
/// handle.
pub struct InterruptPacket {
    pub inner: PacketConn,
    pub handle: Arc<InterruptHandle>,
}

impl crate::outbound::PacketConnection for InterruptPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.clone().notified_owned() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.send_to(payload, dst) => result,
            }
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.clone().notified_owned() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.recv_from() => result,
            }
        })
    }
    // Batch forwarding: without these the trait defaults
    // degrade to per-datagram send_to/recv_from and the
    // direct conn's sendmmsg/recvmmsg never runs behind
    // a group wrapper.
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.clone().notified_owned() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.send_batch(packets) => result,
            }
        })
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.clone().notified_owned() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.recv_batch(max) => result,
            }
        })
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        if self.handle.is_closed() {
            return Some(Err(msg("connection interrupted by group switch")));
        }
        self.inner.try_recv_from()
    }
}

/// Narrow host contract for the group domain (Phase 3d
/// extraction), primitive-typed half. Leaf dials are
/// depth-0; group-chain interrupt registration and
/// exchange-dial guarding stay engine-side, exactly as
/// the former `impl Engine` methods behaved.
pub trait GroupContext: Send + Sync {
    /// This engine's per-box scope (certificate store +
    /// NTP clock), installed around group entry points and
    /// carried into background loops.
    fn scope(&self) -> runtime::EngineScope;
    /// Tagged log point (logFactory.NewLogger(tag)).
    fn log_tagged(&self, level: LogLevel, tag: &str, message: String);
    /// True when an entry at `level` would be emitted
    /// somewhere; lazy call sites check before formatting.
    fn log_enabled(&self, level: LogLevel) -> bool {
        let _ = level;
        true
    }
    /// Filter first, format only when emitted.
    fn log_tagged_lazy(&self, level: LogLevel, tag: &str, message: &dyn Fn() -> String) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }
    /// Outbound logger tag (`outbound/<type>[<tag>]` form,
    /// provider-dynamic nodes included).
    fn outbound_log_tag(&self, tag: &str) -> String;
    /// Provider logger tag (`provider/<type>[<tag>]` form).
    fn provider_log_tag(&self, tag: &str) -> String;
    /// Dial TCP through a resolved leaf outbound/endpoint
    /// (depth 0; URLTest probe dial).
    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Wrap a probe stream in TLS (URLTest https probe,
    /// common/urltest Go-default hello). Builder
    /// convergence B1: the group domain no longer depends
    /// on the tls crate; the engine implements this with
    /// tls::tls_wrap_alpn, behavior unchanged.
    fn tls_wrap_probe<'a>(
        &'a self,
        stream: BoxStream,
        tls: &'a TlsOptions,
        server: &'a str,
    ) -> BoxFuture<'a, Result<(BoxStream, Option<String>), CoreError>>;
    /// Whether a group member supports a network
    /// ("tcp"/"udp"/"icmp"; urltest Select(network) member
    /// filter, adapter Network lists).
    fn member_supports_network(&self, tag: &str, network: &str) -> bool;
}

/// Interrupt registration contract (common/interrupt):
/// dial paths register a finished connection under every
/// group resolved along the way; the group domain owns
/// the table and interrupts on selection switches.
/// `external` marks routed inbound connections (closed on
/// switch only with interrupt_exist_connections);
/// DNS-client and adapter-internal dials are internal.
pub trait GroupConnectionRegistry: Send + Sync {
    /// Register one connection under `groups`; `None`
    /// when no group was resolved (nothing to interrupt).
    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>>;

    /// Wrap a dialed stream for group interruption.
    fn wrap_group_stream(&self, stream: BoxStream, groups: &[String], external: bool) -> BoxStream {
        match self.register_group_connection(groups, external) {
            Some(handle) => Box::pin(InterruptStream::new(stream, handle)),
            None => stream,
        }
    }

    /// Wrap a packet connection for group interruption.
    fn wrap_group_packet(&self, conn: PacketConn, groups: &[String], external: bool) -> PacketConn {
        match self.register_group_connection(groups, external) {
            Some(handle) => Arc::new(InterruptPacket {
                inner: conn,
                handle,
            }),
            None => conn,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// B-T2: group interrupt must wake a pending write
    /// (common/interrupt.Group closes the connection), not
    /// only pending reads.
    #[tokio::test]
    async fn interrupt_wakes_pending_write() {
        let (client, _server) = tokio::io::duplex(1);
        let handle = InterruptHandle::new();
        let mut stream = InterruptStream::new(Box::pin(client), handle.clone());
        // Fill the 1-byte buffer so the next write pends.
        stream.write_all(b"x").await.unwrap();
        let writer = tokio::spawn(async move {
            let result = stream.write_all(b"y").await;
            (stream, result)
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        handle.interrupt();
        let (_stream, result) = tokio::time::timeout(std::time::Duration::from_secs(2), writer)
            .await
            .expect("pending write not woken by interrupt")
            .unwrap();
        assert!(result.is_err(), "interrupted write must fail");
    }

    #[tokio::test]
    async fn interrupt_wakes_pending_read() {
        let (client, _server) = tokio::io::duplex(64);
        let handle = InterruptHandle::new();
        let mut stream = InterruptStream::new(Box::pin(client), handle.clone());
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            stream.read(&mut buf).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        handle.interrupt();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), reader)
            .await
            .expect("pending read not woken by interrupt")
            .unwrap();
        assert_eq!(result.unwrap(), 0, "interrupted read is EOF");
    }
}
